package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	snmp "github.com/wasim-nihal/snmp4go"
)

// Built-in name table: SMI roots, the SNMPv2-MIB system group, common
// IF-MIB objects and standard notification OIDs. This is a small
// convenience map, not a MIB compiler — arbitrary MIB files are not
// loaded by this version (see README limitations). Numeric OIDs always
// work, with or without a leading dot, and "MODULE::name" prefixes are
// accepted and ignored for names in this table.
var builtinNames = map[string]string{
	"iso": "1", "org": "1.3", "dod": "1.3.6", "internet": "1.3.6.1",
	"directory": "1.3.6.1.1", "mgmt": "1.3.6.1.2", "mib-2": "1.3.6.1.2.1",
	"experimental": "1.3.6.1.3", "private": "1.3.6.1.4",
	"enterprises": "1.3.6.1.4.1", "security": "1.3.6.1.5",
	"snmpV2": "1.3.6.1.6", "snmpModules": "1.3.6.1.6.3",
	"snmpTraps": "1.3.6.1.6.3.1.1.5",

	"system": "1.3.6.1.2.1.1", "sysDescr": "1.3.6.1.2.1.1.1",
	"sysObjectID": "1.3.6.1.2.1.1.2", "sysUpTime": "1.3.6.1.2.1.1.3",
	"sysContact": "1.3.6.1.2.1.1.4", "sysName": "1.3.6.1.2.1.1.5",
	"sysLocation": "1.3.6.1.2.1.1.6", "sysServices": "1.3.6.1.2.1.1.7",
	"sysORLastChange": "1.3.6.1.2.1.1.8", "sysORTable": "1.3.6.1.2.1.1.9",
	"snmp":        "1.3.6.1.2.1.11",
	"snmpTrapOID": "1.3.6.1.6.3.1.1.4.1",
	"coldStart":   "1.3.6.1.6.3.1.1.5.1", "warmStart": "1.3.6.1.6.3.1.1.5.2",
	"linkDown": "1.3.6.1.6.3.1.1.5.3", "linkUp": "1.3.6.1.6.3.1.1.5.4",
	"authenticationFailure": "1.3.6.1.6.3.1.1.5.5",

	"interfaces": "1.3.6.1.2.1.2", "ifNumber": "1.3.6.1.2.1.2.1",
	"ifTable": "1.3.6.1.2.1.2.2", "ifEntry": "1.3.6.1.2.1.2.2.1",
	"ifIndex": "1.3.6.1.2.1.2.2.1.1", "ifDescr": "1.3.6.1.2.1.2.2.1.2",
	"ifType": "1.3.6.1.2.1.2.2.1.3", "ifMtu": "1.3.6.1.2.1.2.2.1.4",
	"ifSpeed": "1.3.6.1.2.1.2.2.1.5", "ifPhysAddress": "1.3.6.1.2.1.2.2.1.6",
	"ifAdminStatus": "1.3.6.1.2.1.2.2.1.7", "ifOperStatus": "1.3.6.1.2.1.2.2.1.8",
	"ifLastChange": "1.3.6.1.2.1.2.2.1.9", "ifInOctets": "1.3.6.1.2.1.2.2.1.10",
	"ifInUcastPkts": "1.3.6.1.2.1.2.2.1.11", "ifInErrors": "1.3.6.1.2.1.2.2.1.14",
	"ifOutOctets": "1.3.6.1.2.1.2.2.1.16", "ifOutUcastPkts": "1.3.6.1.2.1.2.2.1.17",
	"ifOutErrors": "1.3.6.1.2.1.2.2.1.20",
	"ifXTable":    "1.3.6.1.2.1.31.1.1", "ifXEntry": "1.3.6.1.2.1.31.1.1.1",
	"ifName": "1.3.6.1.2.1.31.1.1.1.1", "ifHCInOctets": "1.3.6.1.2.1.31.1.1.1.6",
	"ifHCOutOctets": "1.3.6.1.2.1.31.1.1.1.10",
	"ifHighSpeed":   "1.3.6.1.2.1.31.1.1.1.15", "ifAlias": "1.3.6.1.2.1.31.1.1.1.18",
}

type nameEntry struct {
	name string
	oid  snmp.OID
}

var nameEntries []nameEntry
var namesByName = map[string]snmp.OID{}

func init() {
	for name, dotted := range builtinNames {
		// ParseOID requires at least two arcs; "iso" is just {1}.
		oid := snmp.OID{1}
		if dotted != "1" {
			var err error
			oid, err = snmp.ParseOID(dotted)
			if err != nil {
				panic(err)
			}
		}
		namesByName[name] = oid
		nameEntries = append(nameEntries, nameEntry{name, oid})
	}
	// Longest OID first so formatOID finds the most specific name.
	sort.Slice(nameEntries, func(i, j int) bool {
		return len(nameEntries[i].oid) > len(nameEntries[j].oid)
	})
}

// resolveOID accepts a numeric OID ("1.3.6.1.2.1.1.1.0" or with a
// leading dot), a built-in name ("sysDescr"), a name with a numeric
// instance suffix ("sysDescr.0", "ifDescr.2"), or "MODULE::name".
func resolveOID(query string) (snmp.OID, error) {
	q := strings.TrimSpace(query)
	if i := strings.Index(q, "::"); i >= 0 {
		q = q[i+2:]
	}
	q = strings.TrimPrefix(q, ".")
	if q == "" {
		return nil, fmt.Errorf("empty OID")
	}
	if oid, err := snmp.ParseOID(q); err == nil {
		return oid, nil
	}
	// Split trailing numeric arcs off the name: sysDescr.0 -> sysDescr + [0].
	name, suffix := q, []uint32(nil)
	for {
		if base, ok := namesByName[name]; ok {
			return append(base.Clone(), suffix...), nil
		}
		i := strings.LastIndexByte(name, '.')
		if i < 0 {
			break
		}
		n, err := strconv.ParseUint(name[i+1:], 10, 32)
		if err != nil {
			break
		}
		suffix = append([]uint32{uint32(n)}, suffix...)
		name = name[:i]
	}
	return nil, fmt.Errorf("unknown OID or name %q (numeric OIDs always work; built-in names cover the system and interfaces groups)", query)
}

// formatOID renders an OID as longest-known-name + numeric suffix,
// or the dotted numeric form when no built-in name matches.
func formatOID(oid snmp.OID) string {
	for _, e := range nameEntries {
		if oid.HasPrefix(e.oid) {
			if len(e.oid) == len(oid) {
				return e.name
			}
			parts := make([]string, 0, len(oid)-len(e.oid))
			for _, arc := range oid[len(e.oid):] {
				parts = append(parts, strconv.FormatUint(uint64(arc), 10))
			}
			return e.name + "." + strings.Join(parts, ".")
		}
	}
	return oid.String()
}
