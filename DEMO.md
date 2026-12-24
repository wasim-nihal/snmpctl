# snmpctl demo — captured session

Real output from the built prototype (`snmpctl 0.1.0-dev`), captured
2026-12-24. The agent is a local snmp4go test agent on TCP
127.0.0.1:11611 (TCP because the development sandbox blocks UDP
sendto; see README *Verification*), reached through a `demo` profile
in a temporary profiles file, so the commands need no host flags.
`sysUpTime` values are the agent's real uptime at capture time.

## Session

```console
$ snmpctl profiles
* demo	host=127.0.0.1 version=v2c network=tcp

$ snmpctl get sysDescr.0 sysName.0 sysUpTime.0
NAME         OID                TYPE         VALUE
sysDescr.0   1.3.6.1.2.1.1.1.0  OctetString  demo router (snmp4go test agent)
sysName.0    1.3.6.1.2.1.1.5.0  OctetString  demo-router
sysUpTime.0  1.3.6.1.2.1.1.3.0  TimeTicks    51

$ snmpctl walk system
NAME               OID                    TYPE              VALUE
sysDescr.0         1.3.6.1.2.1.1.1.0      OctetString       demo router (snmp4go test agent)
sysObjectID.0      1.3.6.1.2.1.1.2.0      ObjectIdentifier  enterprises.0 (1.3.6.1.4.1.0)
sysUpTime.0        1.3.6.1.2.1.1.3.0      TimeTicks         51
sysContact.0       1.3.6.1.2.1.1.4.0      OctetString       netops@example.com
sysName.0          1.3.6.1.2.1.1.5.0      OctetString       demo-router
sysLocation.0      1.3.6.1.2.1.1.6.0      OctetString       rack 1
sysServices.0      1.3.6.1.2.1.1.7.0      Integer32         72
sysORLastChange.0  1.3.6.1.2.1.1.8.0      TimeTicks         0
sysORTable.1.2.1   1.3.6.1.2.1.1.9.1.2.1  ObjectIdentifier  snmpModules.1 (1.3.6.1.6.3.1)
sysORTable.1.2.2   1.3.6.1.2.1.1.9.1.2.2  ObjectIdentifier  snmpModules.10 (1.3.6.1.6.3.10)
sysORTable.1.2.3   1.3.6.1.2.1.1.9.1.2.3  ObjectIdentifier  snmpModules.11 (1.3.6.1.6.3.11)
sysORTable.1.2.4   1.3.6.1.2.1.1.9.1.2.4  ObjectIdentifier  snmpModules.12 (1.3.6.1.6.3.12)
sysORTable.1.2.5   1.3.6.1.2.1.1.9.1.2.5  ObjectIdentifier  snmpModules.13 (1.3.6.1.6.3.13)
sysORTable.1.2.6   1.3.6.1.2.1.1.9.1.2.6  ObjectIdentifier  snmpModules.15 (1.3.6.1.6.3.15)
sysORTable.1.2.7   1.3.6.1.2.1.1.9.1.2.7  ObjectIdentifier  snmpModules.16 (1.3.6.1.6.3.16)
sysORTable.1.2.8   1.3.6.1.2.1.1.9.1.2.8  ObjectIdentifier  snmpModules.18 (1.3.6.1.6.3.18)
sysORTable.1.3.1   1.3.6.1.2.1.1.9.1.3.1  OctetString       SNMPv2-MIB
sysORTable.1.3.2   1.3.6.1.2.1.1.9.1.3.2  OctetString       SNMP-FRAMEWORK-MIB
sysORTable.1.3.3   1.3.6.1.2.1.1.9.1.3.3  OctetString       SNMP-MPD-MIB
sysORTable.1.3.4   1.3.6.1.2.1.1.9.1.3.4  OctetString       SNMP-TARGET-MIB
sysORTable.1.3.5   1.3.6.1.2.1.1.9.1.3.5  OctetString       SNMP-NOTIFICATION-MIB
sysORTable.1.3.6   1.3.6.1.2.1.1.9.1.3.6  OctetString       SNMP-USER-BASED-SM-MIB
sysORTable.1.3.7   1.3.6.1.2.1.1.9.1.3.7  OctetString       SNMP-VIEW-BASED-ACM-MIB
sysORTable.1.3.8   1.3.6.1.2.1.1.9.1.3.8  OctetString       SNMP-COMMUNITY-MIB
sysORTable.1.4.1   1.3.6.1.2.1.1.9.1.4.1  TimeTicks         0
sysORTable.1.4.2   1.3.6.1.2.1.1.9.1.4.2  TimeTicks         0
sysORTable.1.4.3   1.3.6.1.2.1.1.9.1.4.3  TimeTicks         0
sysORTable.1.4.4   1.3.6.1.2.1.1.9.1.4.4  TimeTicks         0
sysORTable.1.4.5   1.3.6.1.2.1.1.9.1.4.5  TimeTicks         0
sysORTable.1.4.6   1.3.6.1.2.1.1.9.1.4.6  TimeTicks         0
sysORTable.1.4.7   1.3.6.1.2.1.1.9.1.4.7  TimeTicks         0
sysORTable.1.4.8   1.3.6.1.2.1.1.9.1.4.8  TimeTicks         0

$ snmpctl get --json sysName.0
[
  {
    "oid": "1.3.6.1.2.1.1.5.0",
    "name": "sysName.0",
    "type": "OctetString",
    "value": "demo-router"
  }
]

$ snmpctl set sysLocation.0=s:rack-7 && snmpctl get --plain sysLocation.0
NAME           OID                TYPE         VALUE
sysLocation.0  1.3.6.1.2.1.1.6.0  OctetString  rack-7
sysLocation.0 = OctetString: rack-7

$ snmpctl bulk --max-repetitions 3 system
NAME           OID                TYPE              VALUE
sysDescr.0     1.3.6.1.2.1.1.1.0  OctetString       demo router (snmp4go test agent)
sysObjectID.0  1.3.6.1.2.1.1.2.0  ObjectIdentifier  enterprises.0 (1.3.6.1.4.1.0)
sysUpTime.0    1.3.6.1.2.1.1.3.0  TimeTicks         54
```

## Offline helpers

```console
$ snmpctl version
snmpctl 0.1.0-dev
$ snmpctl resolve sysDescr.0 ifDescr.2 1.3.6.1.2.1.1.5.0
sysDescr.0	1.3.6.1.2.1.1.1.0
ifDescr.2	1.3.6.1.2.1.2.2.1.2.2
sysName.0	1.3.6.1.2.1.1.5.0
```

## Help (`snmpctl help`, verbatim)

```console
snmpctl — a modern SNMP command-line manager (SNMPv1, v2c, v3)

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
```
