package main

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	snmp "github.com/wasim-nihal/snmp4go"
)

// parseSetArg parses one SET argument:
//
//	sysLocation.0=rack 7            (bare value = OctetString)
//	sysLocation.0=s:rack 7          (typed)
//	ifAdminStatus.2=i:2
//	1.3.6.1.4.1.9.1=o:sysDescr     (OID value, names allowed)
//
// Type codes: s/string, i/integer32, o/oid, a/ipaddress,
// c/counter32, u/gauge32 (unsigned32), t/timeticks, C/counter64,
// x/opaque (hex), n/null. Long type names are accepted too,
// case-insensitively.
func parseSetArg(arg string) (snmp.Varbind, error) {
	eq := strings.Index(arg, "=")
	if eq < 0 {
		return snmp.Varbind{}, fmt.Errorf("set argument %q: want OID=value or OID=type:value", arg)
	}
	oid, err := resolveOID(strings.TrimSpace(arg[:eq]))
	if err != nil {
		return snmp.Varbind{}, err
	}
	rest := arg[eq+1:]
	typeName, value := "s", rest
	if colon := strings.Index(rest, ":"); colon > 0 {
		if rest[:colon] == "C" { // Counter64; "c" is Counter32
			typeName, value = "counter64", rest[colon+1:]
		} else if _, ok := setTypes[strings.ToLower(rest[:colon])]; ok {
			typeName, value = strings.ToLower(rest[:colon]), rest[colon+1:]
		}
	}
	v, err := parseSetValue(typeName, value)
	if err != nil {
		return snmp.Varbind{}, fmt.Errorf("set argument %q: %w", arg, err)
	}
	return snmp.Varbind{OID: oid, Value: v}, nil
}

var setTypes = map[string]bool{
	"s": true, "string": true, "octetstring": true, "displaystring": true,
	"i": true, "integer": true, "integer32": true, "int": true,
	"o": true, "oid": true, "objectidentifier": true,
	"a": true, "ipaddress": true, "ip": true,
	"c": true, "counter32": true,
	"u": true, "gauge32": true, "unsigned32": true,
	"t": true, "timeticks": true,
	"counter64": true, // capital C handled before lower-casing below
	"x":         true, "opaque": true,
	"n": true, "null": true,
}

func parseSetValue(typeName, value string) (snmp.Value, error) {
	// "C" (Counter64) vs "c" (Counter32) is case-sensitive, like
	// net-snmp; parseSetArg lower-cases, so accept counter64 spelled
	// out and treat a bare "c" as Counter32.
	switch typeName {
	case "s", "string", "octetstring", "displaystring":
		return snmp.StringValue(value), nil
	case "i", "integer", "integer32", "int":
		n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 32)
		if err != nil {
			return snmp.Value{}, fmt.Errorf("invalid Integer32 value %q", value)
		}
		return snmp.Integer32Value(int32(n)), nil
	case "o", "oid", "objectidentifier":
		oid, err := resolveOID(value)
		if err != nil {
			return snmp.Value{}, err
		}
		return snmp.OIDValue(oid), nil
	case "a", "ipaddress", "ip":
		ip, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil {
			return snmp.Value{}, fmt.Errorf("invalid IpAddress value %q", value)
		}
		return snmp.IPAddressValue(ip), nil
	case "c", "counter32":
		n, err := parseUint(value, 32)
		if err != nil {
			return snmp.Value{}, fmt.Errorf("invalid Counter32 value %q", value)
		}
		return snmp.Counter32Value(uint32(n)), nil
	case "u", "gauge32", "unsigned32":
		n, err := parseUint(value, 32)
		if err != nil {
			return snmp.Value{}, fmt.Errorf("invalid Gauge32 value %q", value)
		}
		return snmp.Gauge32Value(uint32(n)), nil
	case "t", "timeticks":
		n, err := parseUint(value, 32)
		if err != nil {
			return snmp.Value{}, fmt.Errorf("invalid TimeTicks value %q", value)
		}
		return snmp.TimeTicksValue(uint32(n)), nil
	case "counter64":
		n, err := parseUint(value, 64)
		if err != nil {
			return snmp.Value{}, fmt.Errorf("invalid Counter64 value %q", value)
		}
		return snmp.Counter64Value(n), nil
	case "x", "opaque":
		b, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(value), "0x"))
		if err != nil {
			return snmp.Value{}, fmt.Errorf("invalid Opaque hex value %q", value)
		}
		return snmp.OpaqueValue(b), nil
	case "n", "null":
		return snmp.NullValue(), nil
	default:
		return snmp.Value{}, fmt.Errorf("unsupported type %q", typeName)
	}
}

func parseUint(value string, bits int) (uint64, error) {
	return strconv.ParseUint(strings.TrimSpace(value), 10, bits)
}
