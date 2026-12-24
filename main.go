// Command snmpctl is a modern SNMP command-line manager: get, getnext,
// walk, bulk, set and trap listen for SNMPv1, v2c and v3, with named
// profiles instead of flag soup and table, plain or JSON output.
//
// It is built on snmp4go, an independent SNMP agent/manager library
// for Go. See README.md for usage, the profile file format and the
// current limitations of this prototype.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	snmp "github.com/wasim-nihal/snmp4go"
)

// version is overridden at release time with -ldflags -X main.version=...
var version = "0.1.0-dev"

const usageText = `snmpctl — a modern SNMP command-line manager (SNMPv1, v2c, v3)

Usage:
  snmpctl <command> [flags] [arguments]

Commands:
  get OID...          fetch exact instances (e.g. sysDescr.0)
  getnext OID...      fetch the next instance after each OID
  walk [OID]          walk a subtree (default: system); GETBULK on v2c/v3
  bulk OID...         one GETBULK request (--non-repeaters, --max-repetitions)
  set OID[=type]:value...   set values, e.g. sysLocation.0=s:rack-7
  trap listen         receive traps/informs (default UDP :162)
  resolve OID...      show numeric OID and built-in name, no network
  profiles            list profiles from the config file
  version             print version
  help                this text (snmpctl help <command> for details)

Target flags (every network command; flags override the profile):
  --profile NAME      profile from ~/.config/snmpctl/profiles.json
  --config PATH       profiles file (default: $SNMPCTL_CONFIG or the above)
  --host HOST         agent host (default 127.0.0.1)
  --port N            agent port (default 161)
  -c, --community S   v1/v2c community (default public)
  --version V         SNMP version: v1, v2c (default), v3
  --network N         udp (default) or tcp
  --timeout D         per-attempt timeout (default 2s)
  --retries N         retries after the first attempt (default 1)
  --context NAME      v3 context name
  -u, --user NAME     v3 user name
  --auth-protocol P   MD5, SHA1, SHA224, SHA256, SHA384, SHA512
  --auth-pass S       auth passphrase (or $SNMPCTL_AUTH_PASS)
  --priv-protocol P   DES, AES128, AES192, AES256
  --priv-pass S       priv passphrase (or $SNMPCTL_PRIV_PASS)

Output flags:
  --json              JSON array of {oid, name, type, value}
  --plain             one "name = Type: value" line per varbind
                      (default: aligned table)

OIDs may be numeric (1.3.6.1.2.1.1.1.0), built-in names (sysDescr),
name.instance (sysDescr.0, ifDescr.2) or MODULE::name. Built-in names
cover the system and interfaces groups; numeric OIDs always work.

Exit codes: 0 success, 1 SNMP/transport error (including exception
values such as noSuchObject), 2 usage error. Errors go to stderr.

Examples:
  snmpctl get --host 192.0.2.1 sysDescr.0 sysUpTime.0
  snmpctl walk --profile core-switch interfaces
  snmpctl get --json --host 192.0.2.1 sysName.0
  snmpctl set --profile lab sysLocation.0=s:rack-7
  snmpctl trap listen --port 1162
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

// run executes one invocation and returns the process exit code.
// It is the testable entry point: no os.Exit, no global output.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help":
		if len(args) > 1 {
			return commandHelp(args[1], stdout, stderr)
		}
		fmt.Fprint(stdout, usageText)
		return 0
	case "version", "--version", "-version":
		fmt.Fprintf(stdout, "snmpctl %s\n", version)
		return 0
	case "get", "getnext", "bulk":
		return runRequest(ctx, args[0], args[1:], stdout, stderr)
	case "walk":
		return runWalk(ctx, args[1:], stdout, stderr)
	case "set":
		return runSet(ctx, args[1:], stdout, stderr)
	case "trap":
		if len(args) > 1 && args[1] == "listen" {
			return runTrapListen(ctx, args[2:], stdout, stderr)
		}
		fmt.Fprintln(stderr, "snmpctl: usage: snmpctl trap listen [flags]")
		return 2
	case "resolve":
		return runResolve(args[1:], stdout, stderr)
	case "profiles":
		return runProfiles(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "snmpctl: unknown command %q\n\n%s", args[0], usageText)
		return 2
	}
}

func commandHelp(cmd string, stdout, stderr io.Writer) int {
	// Per-command help is the command's flag set defaults plus a
	// one-line summary; building the flag set here keeps it truthful.
	summaries := map[string]string{
		"get":      "snmpctl get [flags] OID... — fetch exact instances",
		"getnext":  "snmpctl getnext [flags] OID... — fetch next instances",
		"bulk":     "snmpctl bulk [flags] OID... — one GETBULK request",
		"walk":     "snmpctl walk [flags] [OID] — walk a subtree (default system)",
		"set":      "snmpctl set [flags] OID=type:value... — types: s i o a c u t C x n or long names; bare value = string",
		"trap":     "snmpctl trap listen [flags] — receive traps/informs until Ctrl-C",
		"resolve":  "snmpctl resolve OID... — numeric OID and built-in name, offline",
		"profiles": "snmpctl profiles [--config PATH] — list configured profiles",
	}
	summary, ok := summaries[cmd]
	if !ok {
		fmt.Fprintf(stderr, "snmpctl: no help for %q\n", cmd)
		return 2
	}
	fmt.Fprintln(stdout, summary)
	fmt.Fprintln(stdout)
	fmt.Fprint(stdout, usageText)
	return 0
}

// options holds the flags shared by network commands.
type options struct {
	profile, config           string
	host, network, snmpVer    string
	community, contextName    string
	user, authProto, authPass string
	privProto, privPass       string
	port, retries             int
	timeout                   time.Duration
	jsonOut, plainOut         bool
	visited                   map[string]bool
}

func (o *options) register(fs *flag.FlagSet) {
	fs.StringVar(&o.profile, "profile", "", "profile name from the config file")
	fs.StringVar(&o.config, "config", "", "profiles file path")
	fs.StringVar(&o.host, "host", "", "agent host")
	fs.IntVar(&o.port, "port", 0, "agent port")
	fs.StringVar(&o.network, "network", "", "udp or tcp")
	fs.StringVar(&o.snmpVer, "version", "", "SNMP version: v1, v2c, v3")
	fs.StringVar(&o.community, "community", "", "v1/v2c community")
	fs.StringVar(&o.community, "c", "", "v1/v2c community (short)")
	fs.StringVar(&o.contextName, "context", "", "v3 context name")
	fs.StringVar(&o.user, "user", "", "v3 user name")
	fs.StringVar(&o.user, "u", "", "v3 user name (short)")
	fs.StringVar(&o.authProto, "auth-protocol", "", "v3 auth protocol")
	fs.StringVar(&o.authPass, "auth-pass", "", "v3 auth passphrase")
	fs.StringVar(&o.privProto, "priv-protocol", "", "v3 priv protocol")
	fs.StringVar(&o.privPass, "priv-pass", "", "v3 priv passphrase")
	fs.DurationVar(&o.timeout, "timeout", 0, "per-attempt timeout, e.g. 2s")
	fs.IntVar(&o.retries, "retries", 0, "retries after the first attempt")
	fs.BoolVar(&o.jsonOut, "json", false, "JSON output")
	fs.BoolVar(&o.plainOut, "plain", false, "plain varbind lines")
}

// parseFlags parses args, records which flags were set, and returns
// the positional arguments. Flag errors are usage errors (exit 2).
func (o *options) parseFlags(name string, args []string, stderr io.Writer,
	extra func(*flag.FlagSet)) ([]string, int) {
	fs := flag.NewFlagSet("snmpctl "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	o.register(fs)
	if extra != nil {
		extra(fs)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, 0
		}
		return nil, 2
	}
	o.visited = map[string]bool{}
	fs.Visit(func(f *flag.Flag) { o.visited[f.Name] = true })
	return fs.Args(), -1
}

func (o *options) set(names ...string) bool {
	for _, n := range names {
		if o.visited[n] {
			return true
		}
	}
	return false
}

// resolve merges defaults <- profile <- env passphrases <- flags.
func (o *options) resolve() (settings, outputFormat, error) {
	if o.jsonOut && o.plainOut {
		return settings{}, 0, fmt.Errorf("--json and --plain are mutually exclusive")
	}
	format := formatTable
	if o.jsonOut {
		format = formatJSON
	} else if o.plainOut {
		format = formatPlain
	}

	cfgPath, explicit := o.config, o.set("config")
	if cfgPath == "" {
		cfgPath = defaultConfigPath()
	}
	cfg, err := loadConfig(cfgPath, explicit)
	if err != nil {
		return settings{}, 0, err
	}
	s := defaultSettings()
	profileName := o.profile
	if profileName == "" {
		profileName = cfg.DefaultProfile
	}
	if profileName != "" {
		p, ok := cfg.Profiles[profileName]
		if !ok {
			return settings{}, 0, fmt.Errorf("profile %q not found in %s (have: %s)",
				profileName, cfgPath, strings.Join(cfg.profileNames(), ", "))
		}
		s.applyProfile(p)
	}
	// Passphrases from the environment beat the profile file, so
	// secrets need not live on disk; explicit flags beat both.
	if v := os.Getenv("SNMPCTL_AUTH_PASS"); v != "" {
		s.User.AuthPassphrase = v
	}
	if v := os.Getenv("SNMPCTL_PRIV_PASS"); v != "" {
		s.User.PrivPassphrase = v
	}
	if o.set("host") {
		s.Host = o.host
	}
	if o.set("port") {
		s.Port = o.port
	}
	if o.set("network") {
		s.Network = o.network
	}
	if o.set("version") {
		s.Version = o.snmpVer
	}
	if o.set("community", "c") {
		s.Community = o.community
	}
	if o.set("context") {
		s.ContextName = o.contextName
	}
	if o.set("timeout") {
		s.Timeout = o.timeout
	}
	if o.set("retries") {
		s.Retries = o.retries
	}
	if o.set("user", "u") {
		s.User.Name = o.user
	}
	if o.set("auth-protocol") {
		s.User.AuthProtocol = o.authProto
	}
	if o.set("auth-pass") {
		s.User.AuthPassphrase = o.authPass
	}
	if o.set("priv-protocol") {
		s.User.PrivProtocol = o.privProto
	}
	if o.set("priv-pass") {
		s.User.PrivPassphrase = o.privPass
	}
	return s, format, nil
}

// dial resolves options and connects, with an overall context budget
// covering v3 discovery plus the request, each with retries.
func dial(ctx context.Context, o *options) (*snmp.Client, context.Context, context.CancelFunc, outputFormat, error) {
	s, format, err := o.resolve()
	if err != nil {
		return nil, nil, nil, 0, err
	}
	target, err := s.toTarget()
	if err != nil {
		return nil, nil, nil, 0, err
	}
	budget := s.Timeout*time.Duration(s.Retries+1)*2 + 2*time.Second
	ctx, cancel := context.WithTimeout(ctx, budget)
	client, err := snmp.Dial(ctx, target)
	if err != nil {
		cancel()
		return nil, nil, nil, 0, err
	}
	return client, ctx, cancel, format, nil
}

func fail(stderr io.Writer, err error) int {
	fmt.Fprintf(stderr, "snmpctl: %v\n", err)
	return 1
}

func usageErr(stderr io.Writer, format string, args ...any) int {
	fmt.Fprintf(stderr, "snmpctl: "+format+"\n", args...)
	return 2
}

func parseOIDs(queries []string) ([]snmp.OID, error) {
	oids := make([]snmp.OID, 0, len(queries))
	for _, q := range queries {
		oid, err := resolveOID(q)
		if err != nil {
			return nil, err
		}
		oids = append(oids, oid)
	}
	return oids, nil
}

// runRequest implements get, getnext and bulk.
func runRequest(ctx context.Context, op string, args []string, stdout, stderr io.Writer) int {
	var o options
	nonRepeaters, maxRepetitions := 0, 10
	pos, code := o.parseFlags(op, args, stderr, func(fs *flag.FlagSet) {
		if op == "bulk" {
			fs.IntVar(&nonRepeaters, "non-repeaters", 0, "GETBULK non-repeaters")
			fs.IntVar(&maxRepetitions, "max-repetitions", 10, "GETBULK max-repetitions")
		}
	})
	if code >= 0 {
		return code
	}
	if len(pos) == 0 {
		return usageErr(stderr, "%s needs at least one OID", op)
	}
	oids, err := parseOIDs(pos)
	if err != nil {
		return usageErr(stderr, "%v", err)
	}
	if op == "bulk" && (nonRepeaters < 0 || maxRepetitions < 0 || maxRepetitions > 1000) {
		return usageErr(stderr, "bulk: non-repeaters/max-repetitions out of range")
	}
	client, ctx, cancel, format, err := dial(ctx, &o)
	if err != nil {
		return fail(stderr, err)
	}
	defer cancel()
	defer client.Close()

	var vbs []snmp.Varbind
	switch op {
	case "get":
		vbs, err = client.Get(ctx, oids...)
	case "getnext":
		vbs, err = client.GetNext(ctx, oids...)
	case "bulk":
		vbs, err = client.GetBulk(ctx, int32(nonRepeaters), int32(maxRepetitions), oids...)
	}
	if err != nil {
		return fail(stderr, err)
	}
	if printVarbinds(stdout, vbs, format) {
		fmt.Fprintln(stderr, "snmpctl: agent returned an exception value (see output)")
		return 1
	}
	return 0
}

func runWalk(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var o options
	bulk, noBulk := true, false
	maxVarbinds, maxRepetitions := 10000, 25
	pos, code := o.parseFlags("walk", args, stderr, func(fs *flag.FlagSet) {
		fs.BoolVar(&bulk, "bulk", true, "use GETBULK (v2c/v3)")
		fs.BoolVar(&noBulk, "no-bulk", false, "use GETNEXT instead of GETBULK")
		fs.IntVar(&maxVarbinds, "max", 10000, "stop after this many varbinds")
		fs.IntVar(&maxRepetitions, "max-repetitions", 25, "GETBULK max-repetitions per request")
	})
	if code >= 0 {
		return code
	}
	if len(pos) > 1 {
		return usageErr(stderr, "walk takes at most one root OID")
	}
	rootQuery := "system"
	if len(pos) == 1 {
		rootQuery = pos[0]
	}
	root, err := resolveOID(rootQuery)
	if err != nil {
		return usageErr(stderr, "%v", err)
	}
	if maxVarbinds <= 0 || maxRepetitions <= 0 || maxRepetitions > 1000 {
		return usageErr(stderr, "walk: --max/--max-repetitions out of range")
	}
	s, format, err := o.resolve()
	if err != nil {
		return fail(stderr, err)
	}
	target, err := s.toTarget()
	if err != nil {
		return fail(stderr, err)
	}
	// A walk is many round trips: generous but finite budget. A dead
	// agent still fails via the per-attempt timeout.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	client, err := snmp.Dial(ctx, target)
	if err != nil {
		return fail(stderr, err)
	}
	defer client.Close()

	var vbs []snmp.Varbind
	truncated := false
	errLimit := errors.New("walk limit reached")
	collect := func(vb snmp.Varbind) error {
		if len(vbs) >= maxVarbinds {
			truncated = true
			return errLimit
		}
		vbs = append(vbs, vb)
		return nil
	}
	if bulk && !noBulk && target.Version != snmp.Version1 {
		err = client.BulkWalk(ctx, root, int32(maxRepetitions), collect)
	} else {
		err = client.Walk(ctx, root, collect)
	}
	printVarbinds(stdout, vbs, format)
	if truncated {
		fmt.Fprintf(stderr, "snmpctl: walk truncated at --max %d varbinds\n", maxVarbinds)
		return 1
	}
	if err != nil && !errors.Is(err, errLimit) {
		return fail(stderr, err)
	}
	return 0
}

func runSet(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var o options
	pos, code := o.parseFlags("set", args, stderr, nil)
	if code >= 0 {
		return code
	}
	if len(pos) == 0 {
		return usageErr(stderr, "set needs at least one OID=type:value argument")
	}
	setVBs := make([]snmp.Varbind, 0, len(pos))
	for _, arg := range pos {
		vb, err := parseSetArg(arg)
		if err != nil {
			return usageErr(stderr, "%v", err)
		}
		setVBs = append(setVBs, vb)
	}
	client, ctx, cancel, format, err := dial(ctx, &o)
	if err != nil {
		return fail(stderr, err)
	}
	defer cancel()
	defer client.Close()
	vbs, err := client.Set(ctx, setVBs...)
	if err != nil {
		return fail(stderr, err)
	}
	printVarbinds(stdout, vbs, format)
	return 0
}

func runResolve(args []string, stdout, stderr io.Writer) int {
	var o options
	pos, code := o.parseFlags("resolve", args, stderr, nil)
	if code >= 0 {
		return code
	}
	if len(pos) == 0 {
		return usageErr(stderr, "resolve needs at least one OID or name")
	}
	type resolved struct {
		Input string `json:"input"`
		Name  string `json:"name"`
		OID   string `json:"oid"`
	}
	var out []resolved
	for _, q := range pos {
		oid, err := resolveOID(q)
		if err != nil {
			return usageErr(stderr, "%v", err)
		}
		out = append(out, resolved{q, formatOID(oid), oid.String()})
	}
	if o.jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return 0
	}
	for _, r := range out {
		fmt.Fprintf(stdout, "%s\t%s\n", r.Name, r.OID)
	}
	return 0
}

func runProfiles(args []string, stdout, stderr io.Writer) int {
	var o options
	_, code := o.parseFlags("profiles", args, stderr, nil)
	if code >= 0 {
		return code
	}
	cfgPath, explicit := o.config, o.set("config")
	if cfgPath == "" {
		cfgPath = defaultConfigPath()
	}
	cfg, err := loadConfig(cfgPath, explicit)
	if err != nil {
		return fail(stderr, err)
	}
	names := cfg.profileNames()
	if len(names) == 0 {
		fmt.Fprintf(stdout, "no profiles in %s\n", cfgPath)
		return 0
	}
	for _, name := range names {
		p := cfg.Profiles[name]
		marker := " "
		if name == cfg.DefaultProfile {
			marker = "*"
		}
		// Never print communities or passphrases.
		fmt.Fprintf(stdout, "%s %s\thost=%s version=%s network=%s\n",
			marker, name, orDefault(p.Host, "127.0.0.1"),
			orDefault(p.Version, "v2c"), orDefault(p.Network, "udp"))
	}
	return 0
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// ---- trap listen ----

func runTrapListen(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var o options
	listen := ""
	pos, code := o.parseFlags("trap listen", args, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&listen, "listen", "", "listen address host:port (default :162)")
	})
	if code >= 0 {
		return code
	}
	if len(pos) > 0 {
		return usageErr(stderr, "trap listen takes no arguments")
	}
	s, format, err := o.resolve()
	if err != nil {
		return fail(stderr, err)
	}
	network := strings.ToLower(orDefault(s.Network, "udp"))
	if listen == "" {
		port := 162
		if o.set("port") {
			port = o.port
		}
		listen = fmt.Sprintf(":%d", port)
	}
	// v3 notifications are decoded against known users; take the
	// profile/flag user if one is configured.
	users := map[string]*snmp.User{}
	if s.User.Name != "" {
		user, err := s.User.toUser()
		if err != nil {
			return fail(stderr, err)
		}
		users[user.Name] = user
	}
	var mu sync.Mutex
	handler := func(_ context.Context, msg *snmp.Message, source net.Addr) {
		mu.Lock()
		defer mu.Unlock()
		printNotification(stdout, msg, source, format)
	}
	switch network {
	case "udp", "udp4", "udp6":
		pc, err := net.ListenPacket(network, listen)
		if err != nil {
			return fail(stderr, fmt.Errorf("trap listen %s: %w", listen, err))
		}
		fmt.Fprintf(stderr, "snmpctl: listening for traps on %s/%s (Ctrl-C to stop)\n",
			pc.LocalAddr(), network)
		if err := snmp.ServeNotifications(ctx, pc, users, handler); err != nil &&
			!errors.Is(err, context.Canceled) {
			return fail(stderr, err)
		}
	case "tcp", "tcp4", "tcp6":
		ln, err := net.Listen(network, listen)
		if err != nil {
			return fail(stderr, fmt.Errorf("trap listen %s: %w", listen, err))
		}
		fmt.Fprintf(stderr, "snmpctl: listening for traps on %s/%s (Ctrl-C to stop)\n",
			ln.Addr(), network)
		serveTrapTCP(ctx, ln, users, handler)
	default:
		return usageErr(stderr, "trap listen: unsupported network %q", s.Network)
	}
	return 0
}

// serveTrapTCP accepts BER-framed notifications over TCP (RFC 3430).
// snmp4go's receiver is packet-oriented, so stream framing happens
// here and decoding is delegated to snmp.DecodeMessage. Informs are
// acknowledged with a Response echoing the varbinds.
func serveTrapTCP(ctx context.Context, ln net.Listener,
	users map[string]*snmp.User, handler snmp.NotificationHandler) {
	var mu sync.Mutex
	conns := map[net.Conn]struct{}{}
	go func() {
		<-ctx.Done()
		ln.Close()
		mu.Lock()
		for c := range conns {
			c.Close()
		}
		mu.Unlock()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		mu.Lock()
		conns[conn] = struct{}{}
		mu.Unlock()
		go func(conn net.Conn) {
			defer func() {
				mu.Lock()
				delete(conns, conn)
				mu.Unlock()
				conn.Close()
			}()
			reader := bufio.NewReader(conn)
			for {
				data, err := readBERFrame(reader)
				if err != nil {
					return
				}
				msg, err := snmp.DecodeMessage(data, users)
				if err != nil || msg.PDU == nil {
					continue
				}
				handler(ctx, msg, conn.RemoteAddr())
				if msg.PDU.Type == snmp.PDUInformRequest {
					resp := &snmp.Message{
						Version: msg.Version, Community: msg.Community,
						PDU: &snmp.PDU{Type: snmp.PDUResponse,
							RequestID: msg.PDU.RequestID, Varbinds: msg.PDU.Varbinds},
					}
					if msg.Version == snmp.Version3 {
						resp.MsgID = msg.MsgID
						resp.SecurityModel = msg.SecurityModel
						resp.EngineID = msg.EngineID
						resp.EngineBoots = msg.EngineBoots
						resp.EngineTime = msg.EngineTime
						resp.ContextEngineID = msg.ContextEngineID
						resp.ContextName = msg.ContextName
						resp.UserName = msg.UserName
						resp.User = users[msg.UserName]
					}
					if encoded, err := resp.Encode(); err == nil {
						_, _ = conn.Write(encoded)
					}
				}
			}
		}(conn)
	}
}

// readBERFrame reads one BER TLV (tag + length + content).
func readBERFrame(r *bufio.Reader) ([]byte, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	length := int(head[1])
	header := head
	if head[1]&0x80 != 0 {
		n := int(head[1] & 0x7f)
		if n == 0 || n > 4 {
			return nil, fmt.Errorf("invalid BER length form")
		}
		ext := make([]byte, n)
		if _, err := io.ReadFull(r, ext); err != nil {
			return nil, err
		}
		header = append(header, ext...)
		length = 0
		for _, b := range ext {
			length = length<<8 | int(b)
		}
	}
	if length > 1<<20 {
		return nil, fmt.Errorf("BER message too large: %d bytes", length)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return append(header, body...), nil
}

func printNotification(w io.Writer, msg *snmp.Message, source net.Addr, format outputFormat) {
	if msg.PDU == nil {
		return
	}
	version := "v2c"
	switch msg.Version {
	case snmp.Version1:
		version = "v1"
	case snmp.Version3:
		version = "v3"
	}
	trapOID := ""
	if msg.PDU.Type == snmp.PDUTrapV1 {
		if msg.PDU.GenericTrap >= 0 && msg.PDU.GenericTrap <= 5 {
			trapOID = fmt.Sprintf("1.3.6.1.6.3.1.1.5.%d", msg.PDU.GenericTrap+1)
		} else if msg.PDU.Enterprise != nil {
			trapOID = msg.PDU.Enterprise.Append(0, uint32(msg.PDU.SpecificTrap)).String()
		}
	} else {
		for _, vb := range msg.PDU.Varbinds {
			if vb.OID.Equal(snmp.OIDSnmpTrapOID) && vb.Value.Kind == snmp.KindOID {
				trapOID = vb.Value.OID.String()
				break
			}
		}
	}
	trapName := trapOID
	if oid, err := snmp.ParseOID(trapOID); err == nil {
		trapName = formatOID(oid)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if format == formatJSON {
		outs := make([]varbindOut, 0, len(msg.PDU.Varbinds))
		for _, vb := range msg.PDU.Varbinds {
			outs = append(outs, toOut(vb))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"timestamp": now, "source": source.String(), "version": version,
			"pduType": msg.PDU.Type.String(), "trapOid": trapOID,
			"trapName": trapName, "varbinds": outs,
		})
		return
	}
	fmt.Fprintf(w, "%s %s %s %s %s (%s)\n", now, source, version,
		msg.PDU.Type, trapName, trapOID)
	printVarbinds(w, msg.PDU.Varbinds, formatPlain)
}
