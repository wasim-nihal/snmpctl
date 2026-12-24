# snmpctl

A modern SNMP command-line manager for SNMPv1, v2c and v3: `get`,
`getnext`, `walk`, `bulk`, `set` and `trap listen`, with named
profiles instead of flag soup and table, plain or JSON output.

snmpctl is built on **snmp4go**, an independent SNMP agent/manager
library for Go, and is a sibling of **SNMP Explorer** (the VS Code
MIB browser/manager) in the same ecosystem: one core library, a GUI
for exploring, and this CLI for terminals and scripts.

> **Status: working prototype, not published.** It builds and its
> tests pass (see *Verification* below), but it has not been released,
> has no install channel yet, and has not been verified against real
> network devices. See *Limitations*.

## Build

Requires Go (the module currently declares Go 1.27, matching snmp4go)
and the sibling snmp4go checkout, wired up by a `replace` directive in
`go.mod`:

```sh
cd snmpctl
go build -o snmpctl .
./snmpctl help
```

## Quickstart

Flags come after the command. OIDs may be numeric
(`1.3.6.1.2.1.1.1.0`), built-in names (`sysDescr`), name + instance
(`sysDescr.0`, `ifDescr.2`) or `MODULE::name`. Built-in names cover
the system and interfaces groups plus standard trap OIDs; numeric
OIDs always work.

```sh
# GET (v2c, community public by default)
snmpctl get --host 192.0.2.1 sysDescr.0 sysUpTime.0

# GETNEXT / GETBULK
snmpctl getnext --host 192.0.2.1 system
snmpctl bulk --host 192.0.2.1 --max-repetitions 25 interfaces

# WALK a subtree (GETBULK on v2c/v3, GETNEXT on v1 or with --no-bulk)
snmpctl walk --host 192.0.2.1 system
snmpctl walk --host 192.0.2.1 --max 500 1.3.6.1.4.1

# SET: OID=type:value (bare value = string). Types: s i o a c u t C x n
# or long names (string, integer32, oid, ipaddress, counter32,
# gauge32, timeticks, counter64, opaque, null)
snmpctl set --host 192.0.2.1 -c private sysLocation.0=s:rack-7
snmpctl set --host 192.0.2.1 ifAdminStatus.2=i:2

# Receive traps/informs until Ctrl-C (UDP :162 by default; ports
# below 1024 usually need privileges, so --port 1162 is handy)
snmpctl trap listen --port 1162
snmpctl trap listen --network tcp --port 1162 --json

# Offline helpers
snmpctl resolve sysDescr.0 ifDescr.2
snmpctl profiles
snmpctl version
```

Every command above was exercised against a local snmp4go test agent
in the test suite; `DEMO.md` holds a captured session (get, walk,
JSON, set, bulk) against such an agent. The `192.0.2.1` addresses are
illustrative — point `--host` at a real agent.

## Profiles: no flag soup

Put targets in `~/.config/snmpctl/profiles.json`
(`$XDG_CONFIG_HOME/snmpctl/profiles.json` if set, or `$SNMPCTL_CONFIG`,
or `--config PATH`). Flags override profile values, which override
defaults (host `127.0.0.1`, port 161, UDP, v2c, community `public`,
timeout 2s, 1 retry):

```json
{
  "defaultProfile": "lab",
  "profiles": {
    "lab": {
      "host": "192.0.2.10", "port": 161, "network": "udp",
      "version": "v2c", "community": "public",
      "timeoutMs": 2000, "retries": 1
    },
    "core-switch": {
      "host": "192.0.2.1", "version": "v3",
      "user": {
        "name": "monitor",
        "authProtocol": "SHA256", "authPassphrase": "change-me-auth",
        "privProtocol": "AES128", "privPassphrase": "change-me-priv"
      }
    }
  }
}
```

```sh
snmpctl walk system                    # uses defaultProfile "lab"
snmpctl walk --profile core-switch interfaces
snmpctl get --profile lab --host 192.0.2.99 sysName.0   # flag wins
```

Passphrases can come from the environment instead of the file —
`SNMPCTL_AUTH_PASS` / `SNMPCTL_PRIV_PASS` override the profile, and
`--auth-pass` / `--priv-pass` override both. `snmpctl profiles` lists
profile names and targets but never prints communities or passphrases.

## SNMPv3

Auth protocols: MD5, SHA1, SHA224, SHA256, SHA384, SHA512.
Priv protocols: DES, AES128, AES192, AES256 (privacy requires auth).
Engine discovery and time synchronisation are handled by snmp4go.

```sh
SNMPCTL_AUTH_PASS=... SNMPCTL_PRIV_PASS=... \
snmpctl get --host 192.0.2.1 --version v3 --user monitor \
  --auth-protocol SHA256 --priv-protocol AES128 sysUpTime.0
```

For `trap listen`, the profile/flag v3 user (if any) is the user
incoming v3 notifications are decoded against.

## Output formats

Default is an aligned table:

```
NAME         OID                TYPE         VALUE
sysDescr.0   1.3.6.1.2.1.1.1.0  OctetString  demo router (snmp4go test agent)
sysName.0    1.3.6.1.2.1.1.5.0  OctetString  demo-router
sysUpTime.0  1.3.6.1.2.1.1.3.0  TimeTicks    51
```

`--plain` prints one `name = Type: value` line per varbind.
`--json` prints a JSON array of `{oid, name, type, value}` objects
(`name` omitted when no built-in name matches; `value` is always a
string so 64-bit counters survive float64-based JSON consumers).
For `trap listen --json`, each notification is one JSON object per
line with `timestamp`, `source`, `version`, `pduType`, `trapOid`,
`trapName` and `varbinds`.

Exit codes: `0` success; `1` SNMP/transport error, timeout, a walk
truncated by `--max`, or an exception value in the response
(`noSuchObject`, `noSuchInstance`, `endOfMibView` — still printed);
`2` usage error. Results go to stdout, errors and the trap-listener
banner to stderr.

Timeouts: `--timeout` is per attempt, `--retries` is additional
attempts after the first (0 disables retries). Walks have an overall
2-minute budget and stop at `--max` varbinds (default 10000).

## Verification

```sh
go vet ./...
go build ./...
go test ./...
```

The test suite covers profile/flag merging, OID/name resolution, SET
argument parsing and all three output formats, plus integration tests
that run the CLI end-to-end against an in-process snmp4go agent:
get/getnext/bulk/walk/set, v1, v3 authPriv (SHA-256/AES-128), JSON
output, missing-instance exit code, unreachable-target timeout, and
`trap listen` receiving a real `linkDown` trap.

Those integration tests run over **TCP on localhost**, because the
development sandbox blocks UDP sendto. The UDP code paths are the
same ones the agent/manager library exercises elsewhere, but UDP and
real-device behaviour of this CLI are **not yet verified** — that
needs a run on a normal host against a real agent before any release
claim.

## Limitations

- Prototype: not published, no release binaries, no shell completions,
  no man page yet.
- Built-in names cover the system/interfaces groups and standard
  traps only. Loading arbitrary MIB files for name resolution is not
  implemented in this version (numeric OIDs always work); SNMP
  Explorer already does full MIB browsing if you need that today.
- `trap listen` decodes v3 notifications for a single configured user.
- No table-formatting mode for walked tables, no polling/watch mode,
  no inform *sending* command — candidates for later versions.
- UDP and real-device verification pending (see *Verification*).

## Ecosystem

- **snmp4go** — the Go SNMP agent/manager library this CLI is built on.
- **SNMP Explorer** — VS Code extension for MIB browsing and manager
  operations, sharing the same core.
- **snmpctl** — this CLI, for terminals, scripts and CI.
