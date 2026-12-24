package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"unicode/utf8"

	snmp "github.com/wasim-nihal/snmp4go"
)

// outputFormat selects how varbinds are printed.
type outputFormat int

const (
	formatTable outputFormat = iota // aligned NAME OID TYPE VALUE columns
	formatJSON                      // JSON array, for scripts
	formatPlain                     // one "name = Type: value" line each
)

// varbindOut is the JSON shape. Value is always a string so 64-bit
// counters survive JSON consumers that use float64.
type varbindOut struct {
	OID   string `json:"oid"`
	Name  string `json:"name,omitempty"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

func toOut(vb snmp.Varbind) varbindOut {
	out := varbindOut{OID: vb.OID.String(), Type: vb.Value.Kind.String(),
		Value: valueString(vb.Value)}
	if name := formatOID(vb.OID); name != out.OID {
		out.Name = name
	}
	return out
}

// valueString renders a value for display: printable octet strings as
// text, other binary as hex, OID values with their name when known.
func valueString(v snmp.Value) string {
	switch v.Kind {
	case snmp.KindOctetString:
		if isPrintable(v.Bytes) {
			return string(v.Bytes)
		}
		return "0x" + hex.EncodeToString(v.Bytes)
	case snmp.KindOpaque:
		return "0x" + hex.EncodeToString(v.Bytes)
	case snmp.KindOID:
		if name := formatOID(v.OID); name != v.OID.String() {
			return name + " (" + v.OID.String() + ")"
		}
		return v.OID.String()
	case snmp.KindIPAddress:
		return v.IP.String()
	case snmp.KindInteger32:
		return strconv.FormatInt(int64(v.Int), 10)
	case snmp.KindCounter32, snmp.KindGauge32, snmp.KindTimeTicks, snmp.KindCounter64:
		return strconv.FormatUint(v.Uint, 10)
	default: // NULL and exception values (noSuchObject, ...)
		return v.Kind.String()
	}
}

func isPrintable(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if (r < 0x20 && r != '\t') || r == 0x7f {
			return false
		}
	}
	return true
}

// printVarbinds writes varbinds in the chosen format. It returns true
// if any varbind is an exception value (noSuchObject etc.), which the
// caller turns into a non-zero exit code after printing.
func printVarbinds(w io.Writer, vbs []snmp.Varbind, format outputFormat) bool {
	hasException := false
	for _, vb := range vbs {
		if vb.Value.Kind.IsException() {
			hasException = true
		}
	}
	switch format {
	case formatJSON:
		outs := make([]varbindOut, 0, len(vbs))
		for _, vb := range vbs {
			outs = append(outs, toOut(vb))
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(outs)
	case formatPlain:
		for _, vb := range vbs {
			fmt.Fprintf(w, "%s = %s: %s\n", formatOID(vb.OID),
				vb.Value.Kind, valueString(vb.Value))
		}
	default:
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tOID\tTYPE\tVALUE")
		for _, vb := range vbs {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", formatOID(vb.OID),
				vb.OID, vb.Value.Kind, strings.ReplaceAll(valueString(vb.Value), "\n", " "))
		}
		_ = tw.Flush()
	}
	return hasException
}
