package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	snmp "github.com/wasim-nihal/snmp4go"
)

func TestResolveAndFormatOID(t *testing.T) {
	cases := map[string]string{
		"sysDescr":              "1.3.6.1.2.1.1.1",
		"sysDescr.0":            "1.3.6.1.2.1.1.1.0",
		"SNMPv2-MIB::sysName.0": "1.3.6.1.2.1.1.5.0",
		"ifDescr.2":             "1.3.6.1.2.1.2.2.1.2.2",
		"1.3.6.1.2.1.1.3.0":     "1.3.6.1.2.1.1.3.0",
		".1.3.6.1.2.1.1":        "1.3.6.1.2.1.1",
		"system":                "1.3.6.1.2.1.1",
		"linkDown":              "1.3.6.1.6.3.1.1.5.3",
	}
	for in, want := range cases {
		oid, err := resolveOID(in)
		if err != nil || oid.String() != want {
			t.Errorf("resolveOID(%q) = %v, %v; want %s", in, oid, err, want)
		}
	}
	if _, err := resolveOID("noSuchName.0"); err == nil {
		t.Error("resolveOID(noSuchName.0) should fail")
	}
	if got := formatOID(snmp.MustOID("1.3.6.1.2.1.1.1.0")); got != "sysDescr.0" {
		t.Errorf("formatOID = %q", got)
	}
	if got := formatOID(snmp.MustOID("1.3.6.1.4.1.99999.1")); got != "enterprises.99999.1" {
		t.Errorf("formatOID enterprise = %q", got)
	}
}

func TestProfileMergingFlagsOverride(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "profiles.json")
	cfg := `{"defaultProfile":"lab","profiles":{
		"lab":{"host":"192.0.2.10","port":1161,"network":"tcp","version":"v3",
		       "timeoutMs":500,"retries":0,
		       "user":{"name":"alice","authProtocol":"SHA256",
		               "authPassphrase":"auth-password",
		               "privProtocol":"AES128","privPassphrase":"priv-password"}},
		"core":{"host":"192.0.2.1","community":"s3cret"}}}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	// Default profile applies; --host and --retries override it.
	var o options
	_, code := o.parseFlags("get", []string{"--config", cfgPath,
		"--host", "192.0.2.99", "--retries", "3", "sysDescr.0"},
		&bytes.Buffer{}, nil)
	if code >= 0 {
		t.Fatalf("parseFlags code %d", code)
	}
	s, _, err := o.resolve()
	if err != nil {
		t.Fatal(err)
	}
	if s.Host != "192.0.2.99" || s.Port != 1161 || s.Network != "tcp" ||
		s.Version != "v3" || s.Timeout != 500*time.Millisecond || s.Retries != 3 {
		t.Errorf("merged settings = %+v", s)
	}
	target, err := s.toTarget()
	if err != nil {
		t.Fatal(err)
	}
	if target.User == nil || target.User.Name != "alice" ||
		target.User.AuthProtocol != snmp.AuthSHA256 ||
		target.User.PrivProtocol != snmp.PrivAES128 || target.NoRetry {
		t.Errorf("target = %+v user=%+v", target, target.User)
	}
	// Named profile + env passphrase override.
	t.Setenv("SNMPCTL_AUTH_PASS", "env-pass")
	var o2 options
	o2.parseFlags("get", []string{"--config", cfgPath, "--profile", "core",
		"sysDescr.0"}, &bytes.Buffer{}, nil)
	s2, _, err := o2.resolve()
	if err != nil {
		t.Fatal(err)
	}
	if s2.Host != "192.0.2.1" || s2.Community != "s3cret" || s2.Version != "v2c" {
		t.Errorf("core settings = %+v", s2)
	}
	// Unknown profile is an error naming what exists.
	var o3 options
	o3.parseFlags("get", []string{"--config", cfgPath, "--profile", "nope",
		"sysDescr.0"}, &bytes.Buffer{}, nil)
	if _, _, err := o3.resolve(); err == nil ||
		!strings.Contains(err.Error(), "lab") {
		t.Errorf("unknown profile err = %v", err)
	}
	// Missing explicit config is an error; missing default is not.
	var o4 options
	o4.parseFlags("get", []string{"--config", filepath.Join(dir, "absent.json"),
		"sysDescr.0"}, &bytes.Buffer{}, nil)
	if _, _, err := o4.resolve(); err == nil {
		t.Error("missing explicit config should error")
	}
	if _, err := loadConfig(filepath.Join(dir, "absent.json"), false); err != nil {
		t.Errorf("missing default config should be fine: %v", err)
	}
}

func TestParseSetArg(t *testing.T) {
	cases := []struct {
		arg  string
		oid  string
		kind snmp.Kind
	}{
		{"sysLocation.0=rack 7", "1.3.6.1.2.1.1.6.0", snmp.KindOctetString},
		{"sysLocation.0=s:rack:7", "1.3.6.1.2.1.1.6.0", snmp.KindOctetString},
		{"ifAdminStatus.2=i:2", "1.3.6.1.2.1.2.2.1.7.2", snmp.KindInteger32},
		{"sysContact.0=integer32:-1", "1.3.6.1.2.1.1.4.0", snmp.KindInteger32},
		{"1.3.6.1.4.1.1.1=o:sysDescr", "1.3.6.1.4.1.1.1", snmp.KindOID},
		{"1.3.6.1.4.1.1.2=a:192.0.2.1", "1.3.6.1.4.1.1.2", snmp.KindIPAddress},
		{"1.3.6.1.4.1.1.3=c:42", "1.3.6.1.4.1.1.3", snmp.KindCounter32},
		{"1.3.6.1.4.1.1.4=C:18446744073709551615", "1.3.6.1.4.1.1.4", snmp.KindCounter64},
		{"1.3.6.1.4.1.1.5=u:7", "1.3.6.1.4.1.1.5", snmp.KindGauge32},
		{"1.3.6.1.4.1.1.6=t:99", "1.3.6.1.4.1.1.6", snmp.KindTimeTicks},
		{"1.3.6.1.4.1.1.7=x:deadbeef", "1.3.6.1.4.1.1.7", snmp.KindOpaque},
	}
	for _, c := range cases {
		vb, err := parseSetArg(c.arg)
		if err != nil || vb.OID.String() != c.oid || vb.Value.Kind != c.kind {
			t.Errorf("parseSetArg(%q) = %+v, %v", c.arg, vb, err)
		}
	}
	for _, bad := range []string{"sysName.0", "sysName.0=i:abc", "=s:x", "nope.0=s:x"} {
		if _, err := parseSetArg(bad); err == nil {
			t.Errorf("parseSetArg(%q) should fail", bad)
		}
	}
}

func TestOutputFormats(t *testing.T) {
	vbs := []snmp.Varbind{
		{OID: snmp.MustOID("1.3.6.1.2.1.1.5.0"), Value: snmp.StringValue("router-1")},
		{OID: snmp.MustOID("1.3.6.1.2.1.1.3.0"), Value: snmp.TimeTicksValue(12345)},
		{OID: snmp.MustOID("1.3.6.1.4.1.99999.1.0"), Value: snmp.NoSuchObjectValue()},
	}
	var table bytes.Buffer
	if !printVarbinds(&table, vbs, formatTable) {
		t.Error("table: exception not reported")
	}
	for _, want := range []string{"NAME", "sysName.0", "router-1", "noSuchObject"} {
		if !strings.Contains(table.String(), want) {
			t.Errorf("table missing %q:\n%s", want, table.String())
		}
	}
	var plain bytes.Buffer
	printVarbinds(&plain, vbs[:2], formatPlain)
	if !strings.Contains(plain.String(), "sysName.0 = OctetString: router-1") {
		t.Errorf("plain = %q", plain.String())
	}
	var js bytes.Buffer
	printVarbinds(&js, vbs[:1], formatJSON)
	var decoded []varbindOut
	if err := json.Unmarshal(js.Bytes(), &decoded); err != nil ||
		len(decoded) != 1 || decoded[0].Name != "sysName.0" ||
		decoded[0].Value != "router-1" || decoded[0].OID != "1.3.6.1.2.1.1.5.0" {
		t.Errorf("json = %s (%v)", js.String(), err)
	}
}

func TestHelpVersionAndUsageErrors(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"help"}, &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "snmpctl get") {
		t.Errorf("help code/out = %d %q", code, out.String())
	}
	out.Reset()
	if code := run(context.Background(), []string{"version"}, &out, &errb); code != 0 ||
		!strings.HasPrefix(out.String(), "snmpctl ") {
		t.Errorf("version = %d %q", code, out.String())
	}
	if code := run(context.Background(), []string{"frobnicate"}, &out, &errb); code != 2 {
		t.Errorf("unknown command code = %d", code)
	}
	if code := run(context.Background(), []string{"get"}, &out, &errb); code != 2 {
		t.Errorf("get without OID code = %d", code)
	}
	out.Reset()
	if code := run(context.Background(),
		[]string{"resolve", "sysDescr.0", "1.3.6.1.2.1.1.5.0"}, &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "sysDescr.0\t1.3.6.1.2.1.1.1.0") {
		t.Errorf("resolve = %d %q", code, out.String())
	}
}

// startAgent runs an in-process snmp4go agent on TCP localhost. TCP is
// used because this sandbox blocks UDP sendto; the same CLI code paths
// serve UDP on a normal host (see README limitations).
func startAgent(t *testing.T) int {
	t.Helper()
	rw := snmp.ViewPolicy{Read: snmp.View{All: true}, Write: snmp.View{All: true}}
	agent, err := snmp.NewAgent(snmp.AgentConfig{
		Communities: []snmp.Community{{Name: "public", Policy: rw}},
		Users: []*snmp.User{{
			Name: "alice", AuthProtocol: snmp.AuthSHA256,
			AuthPassphrase: "auth-password",
			PrivProtocol:   snmp.PrivAES128, PrivPassphrase: "priv-password",
		}},
		UserPolicies: map[string]snmp.ViewPolicy{"alice": rw},
		System: snmp.SystemConfig{
			Descr: "snmpctl test agent", Name: "testbox",
			Location: "rack 1", Services: 72,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	agent.Register(snmp.Int32Scalar(
		snmp.MustOID("1.3.6.1.4.1.99999.1"), snmp.ReadWrite, 42))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen on localhost TCP: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = agent.ServeListener(ctx, ln) }()
	return ln.Addr().(*net.TCPAddr).Port
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestIntegrationAgainstAgentTCP(t *testing.T) {
	port := startAgent(t)
	base := []string{"--host", "127.0.0.1", "--port", fmt.Sprint(port),
		"--network", "tcp", "--timeout", "2s", "--retries", "0"}
	withBase := func(cmd string, extra ...string) []string {
		return append(append([]string{cmd}, base...), extra...)
	}

	code, out, errb := runCLI(t, withBase("get", "sysDescr.0", "sysName.0")...)
	if code != 0 || !strings.Contains(out, "snmpctl test agent") ||
		!strings.Contains(out, "testbox") {
		t.Fatalf("get = %d out=%q err=%q", code, out, errb)
	}
	code, out, _ = runCLI(t, withBase("get", "--json", "sysUpTime.0")...)
	var decoded []varbindOut
	if code != 0 || json.Unmarshal([]byte(out), &decoded) != nil ||
		len(decoded) != 1 || decoded[0].Type != "TimeTicks" {
		t.Fatalf("get --json = %d %q", code, out)
	}
	code, out, _ = runCLI(t, withBase("getnext", "system")...)
	if code != 0 || !strings.Contains(out, "sysDescr.0") {
		t.Fatalf("getnext = %d %q", code, out)
	}
	code, out, _ = runCLI(t, withBase("bulk", "--max-repetitions", "3", "system")...)
	if code != 0 || strings.Count(out, "\n") < 4 {
		t.Fatalf("bulk = %d %q", code, out)
	}
	code, out, _ = runCLI(t, withBase("walk", "system")...)
	if code != 0 || !strings.Contains(out, "sysServices.0") {
		t.Fatalf("walk = %d %q", code, out)
	}
	code, out, _ = runCLI(t, withBase("walk", "--no-bulk", "--plain",
		"1.3.6.1.4.1.99999")...)
	if code != 0 || !strings.Contains(out, "Integer32: 42") {
		t.Fatalf("walk enterprise = %d %q", code, out)
	}
	// SET then GET back; v1 get; v3 authPriv get.
	code, out, errb = runCLI(t, withBase("set", "sysLocation.0=s:rack 7")...)
	if code != 0 || !strings.Contains(out, "rack 7") {
		t.Fatalf("set = %d %q %q", code, out, errb)
	}
	code, out, _ = runCLI(t, withBase("get", "--version", "v1", "sysLocation.0")...)
	if code != 0 || !strings.Contains(out, "rack 7") {
		t.Fatalf("v1 get = %d %q", code, out)
	}
	code, out, errb = runCLI(t, withBase("get", "--version", "v3",
		"--user", "alice", "--auth-protocol", "SHA256",
		"--auth-pass", "auth-password", "--priv-protocol", "AES128",
		"--priv-pass", "priv-password", "sysName.0")...)
	if code != 0 || !strings.Contains(out, "testbox") {
		t.Fatalf("v3 get = %d %q %q", code, out, errb)
	}
	// Missing instance: printed, but exit 1.
	code, out, _ = runCLI(t, withBase("get", "1.3.6.1.4.1.99999.99.0")...)
	if code != 1 {
		t.Fatalf("missing instance code = %d out=%q", code, out)
	}
}

// syncBuffer is a goroutine-safe bytes.Buffer for tests where the code
// under test writes from its own goroutines while the test polls output.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestIntegrationTrapListenTCP(t *testing.T) {
	// Reserve a free port, then hand it to `trap listen`.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out, errb syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"trap", "listen", "--network", "tcp",
			"--listen", fmt.Sprintf("127.0.0.1:%d", port), "--json"}, &out, &errb)
	}()
	// Wait until the listener accepts, then send a real trap via snmp4go.
	deadline := time.Now().Add(5 * time.Second)
	var client *snmp.Client
	for time.Now().Before(deadline) {
		cctx, ccancel := context.WithTimeout(context.Background(), time.Second)
		client, err = snmp.Dial(cctx, snmp.Target{
			Network: "tcp", Address: fmt.Sprintf("127.0.0.1:%d", port),
			Version: snmp.Version2c, Community: "public",
			Timeout: time.Second, NoRetry: true,
		})
		ccancel()
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if client == nil {
		t.Fatalf("trap listener never accepted: %v (stderr %q)", err, errb.String())
	}
	defer client.Close()
	err = client.SendTrap(context.Background(), 12345, snmp.OIDLinkDown,
		snmp.Varbind{OID: snmp.MustOID("1.3.6.1.2.1.2.2.1.1.3"),
			Value: snmp.Integer32Value(3)})
	if err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(out.String(), "linkDown") {
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("trap listen exit = %d stderr=%q", code, errb.String())
	}
	if !strings.Contains(out.String(), `"trapName":"linkDown"`) ||
		!strings.Contains(out.String(), "ifIndex.3") {
		t.Fatalf("trap output = %q", out.String())
	}
}

func TestUnreachableTargetFails(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	start := time.Now()
	code, _, errb := runCLI(t, "get", "--host", "127.0.0.1",
		"--port", fmt.Sprint(port), "--network", "tcp",
		"--timeout", "300ms", "--retries", "0", "sysDescr.0")
	if code != 1 || errb == "" {
		t.Fatalf("unreachable = %d err=%q", code, errb)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("unreachable target took too long")
	}
}
