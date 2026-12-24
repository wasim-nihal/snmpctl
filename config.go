package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	snmp "github.com/wasim-nihal/snmp4go"
)

// Profile is one named target in the config file. Every field is
// optional; flags override profile values, which override defaults.
type Profile struct {
	Host        string      `json:"host,omitempty"`
	Port        int         `json:"port,omitempty"`
	Network     string      `json:"network,omitempty"` // udp (default) or tcp
	Version     string      `json:"version,omitempty"` // v1, v2c (default), v3
	Community   string      `json:"community,omitempty"`
	ContextName string      `json:"contextName,omitempty"`
	TimeoutMs   int         `json:"timeoutMs,omitempty"`
	Retries     *int        `json:"retries,omitempty"`
	User        *UserConfig `json:"user,omitempty"`
}

// UserConfig is the SNMPv3 USM user in a profile.
type UserConfig struct {
	Name           string `json:"name,omitempty"`
	AuthProtocol   string `json:"authProtocol,omitempty"` // none, MD5, SHA1, SHA224, SHA256, SHA384, SHA512
	AuthPassphrase string `json:"authPassphrase,omitempty"`
	PrivProtocol   string `json:"privProtocol,omitempty"` // none, DES, AES128, AES192, AES256
	PrivPassphrase string `json:"privPassphrase,omitempty"`
}

// Config is the profiles file: ~/.config/snmpctl/profiles.json by
// default, or $SNMPCTL_CONFIG, or --config.
type Config struct {
	DefaultProfile string             `json:"defaultProfile,omitempty"`
	Profiles       map[string]Profile `json:"profiles,omitempty"`
}

// defaultConfigPath returns the config location, honouring
// $SNMPCTL_CONFIG and $XDG_CONFIG_HOME.
func defaultConfigPath() string {
	if p := os.Getenv("SNMPCTL_CONFIG"); p != "" {
		return p
	}
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "snmpctl", "profiles.json")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "snmpctl", "profiles.json")
}

// loadConfig reads the profiles file. A missing default file is not an
// error (flags alone must work); a missing explicitly named file is.
func loadConfig(path string, explicit bool) (*Config, error) {
	if path == "" {
		return &Config{}, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) && !explicit {
			return &Config{}, nil
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	return &cfg, nil
}

// profileNames returns sorted profile names (for `snmpctl profiles`).
func (c *Config) profileNames() []string {
	names := make([]string, 0, len(c.Profiles))
	for n := range c.Profiles {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// settings is the fully merged view: defaults <- profile <- env
// passphrases <- flags. It converts to an snmp.Target for dialling.
type settings struct {
	Host        string
	Port        int
	Network     string
	Version     string
	Community   string
	ContextName string
	Timeout     time.Duration
	Retries     int
	User        UserConfig
}

func defaultSettings() settings {
	return settings{
		Host: "127.0.0.1", Port: 161, Network: "udp",
		Version: "v2c", Community: "public",
		Timeout: 2 * time.Second, Retries: 1,
	}
}

// applyProfile overlays non-zero profile fields onto s.
func (s *settings) applyProfile(p Profile) {
	if p.Host != "" {
		s.Host = p.Host
	}
	if p.Port != 0 {
		s.Port = p.Port
	}
	if p.Network != "" {
		s.Network = p.Network
	}
	if p.Version != "" {
		s.Version = p.Version
	}
	if p.Community != "" {
		s.Community = p.Community
	}
	if p.ContextName != "" {
		s.ContextName = p.ContextName
	}
	if p.TimeoutMs > 0 {
		s.Timeout = time.Duration(p.TimeoutMs) * time.Millisecond
	}
	if p.Retries != nil {
		s.Retries = *p.Retries
	}
	if p.User != nil {
		if p.User.Name != "" {
			s.User.Name = p.User.Name
		}
		if p.User.AuthProtocol != "" {
			s.User.AuthProtocol = p.User.AuthProtocol
		}
		if p.User.AuthPassphrase != "" {
			s.User.AuthPassphrase = p.User.AuthPassphrase
		}
		if p.User.PrivProtocol != "" {
			s.User.PrivProtocol = p.User.PrivProtocol
		}
		if p.User.PrivPassphrase != "" {
			s.User.PrivPassphrase = p.User.PrivPassphrase
		}
	}
}

// toTarget validates the merged settings and builds an snmp.Target.
func (s settings) toTarget() (snmp.Target, error) {
	host := strings.TrimSpace(s.Host)
	if host == "" {
		return snmp.Target{}, fmt.Errorf("host is required (set --host or a profile host)")
	}
	if s.Port < 1 || s.Port > 65535 {
		return snmp.Target{}, fmt.Errorf("port %d out of range", s.Port)
	}
	network := strings.ToLower(strings.TrimSpace(s.Network))
	switch network {
	case "udp", "udp4", "udp6", "tcp", "tcp4", "tcp6":
	default:
		return snmp.Target{}, fmt.Errorf("unsupported network %q (want udp or tcp)", s.Network)
	}
	var version snmp.Version
	switch strings.ToLower(strings.TrimSpace(s.Version)) {
	case "v1", "1":
		version = snmp.Version1
	case "v2c", "2c", "2", "":
		version = snmp.Version2c
	case "v3", "3":
		version = snmp.Version3
	default:
		return snmp.Target{}, fmt.Errorf("unsupported version %q (want v1, v2c or v3)", s.Version)
	}
	if s.Timeout <= 0 {
		return snmp.Target{}, fmt.Errorf("timeout must be positive")
	}
	if s.Retries < 0 || s.Retries > 10 {
		return snmp.Target{}, fmt.Errorf("retries %d out of range 0..10", s.Retries)
	}
	t := snmp.Target{
		Network:     network,
		Address:     net.JoinHostPort(host, strconv.Itoa(s.Port)),
		Version:     version,
		Community:   s.Community,
		ContextName: s.ContextName,
		Timeout:     s.Timeout,
		Retries:     s.Retries,
		NoRetry:     s.Retries == 0,
	}
	if version == snmp.Version3 {
		user, err := s.User.toUser()
		if err != nil {
			return snmp.Target{}, err
		}
		t.User = user
		t.Community = ""
	}
	return t, nil
}

func (u UserConfig) toUser() (*snmp.User, error) {
	if strings.TrimSpace(u.Name) == "" {
		return nil, fmt.Errorf("SNMPv3 needs a user name (--user or profile user.name)")
	}
	auth, err := parseAuthProtocol(u.AuthProtocol)
	if err != nil {
		return nil, err
	}
	priv, err := parsePrivProtocol(u.PrivProtocol)
	if err != nil {
		return nil, err
	}
	if auth != snmp.AuthNone && u.AuthPassphrase == "" {
		return nil, fmt.Errorf("auth protocol %s needs a passphrase (--auth-pass, $SNMPCTL_AUTH_PASS, or profile)", u.AuthProtocol)
	}
	if priv != snmp.PrivNone && auth == snmp.AuthNone {
		return nil, fmt.Errorf("privacy requires authentication (set an auth protocol)")
	}
	return &snmp.User{
		Name:           u.Name,
		AuthProtocol:   auth,
		AuthPassphrase: u.AuthPassphrase,
		PrivProtocol:   priv,
		PrivPassphrase: u.PrivPassphrase,
	}, nil
}

func normalizeProto(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.ReplaceAll(n, "-", "")
	n = strings.ReplaceAll(n, "_", "")
	return strings.ReplaceAll(n, " ", "")
}

func parseAuthProtocol(name string) (snmp.AuthProtocol, error) {
	switch normalizeProto(name) {
	case "", "none", "noauth":
		return snmp.AuthNone, nil
	case "md5":
		return snmp.AuthMD5, nil
	case "sha", "sha1":
		return snmp.AuthSHA1, nil
	case "sha224":
		return snmp.AuthSHA224, nil
	case "sha256":
		return snmp.AuthSHA256, nil
	case "sha384":
		return snmp.AuthSHA384, nil
	case "sha512":
		return snmp.AuthSHA512, nil
	default:
		return snmp.AuthNone, fmt.Errorf("unsupported auth protocol %q (want MD5, SHA1, SHA224, SHA256, SHA384 or SHA512)", name)
	}
}

func parsePrivProtocol(name string) (snmp.PrivProtocol, error) {
	switch normalizeProto(name) {
	case "", "none", "nopriv":
		return snmp.PrivNone, nil
	case "des":
		return snmp.PrivDES, nil
	case "aes", "aes128":
		return snmp.PrivAES128, nil
	case "aes192":
		return snmp.PrivAES192, nil
	case "aes256":
		return snmp.PrivAES256, nil
	default:
		return snmp.PrivNone, fmt.Errorf("unsupported priv protocol %q (want DES, AES128, AES192 or AES256)", name)
	}
}
