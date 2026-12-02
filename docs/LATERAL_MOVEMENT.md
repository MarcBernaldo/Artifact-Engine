# Lateral movement graph

At the end of every run the engine puts the logons of all the machines together
and shows who moved where. Two files at the case root:

| File | What it is |
|---|---|
| `lateral_movement.html` | The graph. Opens in any browser, offline, with nothing to install. |
| `lateral_movement.csv` | Every logon relation found, one row each. The graph shows a selection; the CSV has all of it. |

To rebuild only these two files from results already on disk (seconds, nothing
re-parsed):

```powershell
aeng lateral -p "C:\Cases\my-case"
```

![lateral_movement.html over a synthetic case](img/lateral_movement.png)

*A synthetic case: RDP password spraying from the internet against an exposed
server, the admin account it got spreading over SMB, explicit credentials and
Kerberos on the side, and an SSH brute force that worked on Linux. Five pivot
chains, listed in time order beside the graph.*

## What it reads

The logons each machine already produced; never the raw evidence again.

- **Windows**: Security log logons (4624, 4625, 4648) and Kerberos (4768, 4769);
  RDP from both ends (the RDP client's log and registry history on the machine
  that connected, the session logs on the machine connected to); share paths
  typed by hand (`\\host\share`).
- **Linux**: SSH logins and failures (`auth.log`, `wtmp`, `btmp`) and the hosts
  each account connected to (`known_hosts`).
- **Loose event logs** (`evtx-<label>` folders) count as a Windows machine.

Shadow copies are left out: they would repeat every logon of the live disk.

The two ends complement each other: the target's Security log may have rolled
over, or the target was never collected, but the machine that started the
connection still remembers it.

## What the graph shows

The CSV keeps every relation. The graph keeps every machine you collected, and
only the relations with a **reason** to look at them:

| Reason | Meaning |
|---|---|
| `failed_logon` | Failed logons: spraying or brute force. |
| `invalid_user` | SSH attempts with an account that does not exist. |
| `brute_success` | An SSH login that worked after the same account, from the same source, failed 5 or more times. |
| `anonymous_logon` | A network null session: enumeration, relay or exploit. |
| `rdp_public` | A successful RDP from an internet address straight onto the host. |
| `explicit_creds` | Credentials typed for another account (4648, runas). |
| `kerberos_service` | A Kerberos ticket for a service on another collected host. |
| `rdp_outbound` | A host this machine connected to by RDP (registry history). |
| `typed_unc` | A share path typed by hand. |
| `untrusted_cert` | The user accepted a bad RDP certificate. |
| `case_to_case` | Movement between two machines you collected. |
| `chain` | Part of a pivot chain (below). |

A normal successful RDP or SSH logon between internal hosts is **not** a reason:
that is everyday administration, and flagging all of it would bury the rest. It
stays in the CSV.

**Pivot chains.** An account logs on to host B, and within 12 hours the same
account goes from B to another host. That is the shape of lateral movement. Each
chain is listed in the **Attack paths** panel; click one to highlight it. Machine
accounts (`HOST$`) are left out.

**Many attackers.** Internet addresses that only ever failed are one spraying
campaign, not hundreds of findings. Past a limit only the loudest are drawn, and
the header says how many were hidden. An address that logged on **successfully**
with a strong reason is never hidden.

**Node colours.** `dc` (a domain controller: it logged Kerberos ticket events),
`case` (a collected Windows machine), `linux` (a collected Linux machine),
`server` (a machine outside the case reached by name), `external` (a private
address, or one inside your `internal_networks`) and `public` (an internet
address, in magenta).

## Using the page

- **Search** a user or a host.
- **Filter** by how the access was made (RDP, network, Kerberos, SSH, explicit
  credentials, ...) and, separately, by whether it worked. A failure is drawn
  dashed.
- **Filter by reason**: pick `chain`, or `brute_success` with `anonymous_logon`,
  to see only those.
- **Public IPs only** and **case to case only** switches.
- **Calendar** (UTC): click a day, drag for a range, ctrl-click to add days. The
  play button walks the selected days in order.
- **Click a host** to see its accounts, peers and time window; the timeline on
  the side narrows to it.
- **copy IPs** puts the visible external addresses on the clipboard; **export
  CSV** saves the visible edges.
- Hover any chip for a one-line explanation.

## The CSV

Columns: `src`, `dst`, `user`, `logon_type`, `event_id`, `status` (`ok` or
`failed`), `count`, `first_seen_utc`, `last_seen_utc`, `src_in_case`,
`src_scope`, `suspicious`, `reasons`. Most flagged first.

`src_scope` says where the source is: `public`, `internal` (inside
`internal_networks`), `private`, or empty when the source is a host name rather
than an address.

All times are UTC, in the CSV and in the page.

## Reading it

- `count` is events, not sessions: a service that reconnects inflates it.
- Kerberos 4769 into the domain controller from machines outside the case is
  routine; it stays in the CSV.
- Registry-based edges (RDP history, typed paths) carry the **last** use, not
  each use.
- A machine whose collection has no system information cannot be matched by its
  IP: connections to it appear as a bare address.
- An `evtx-<label>` folder is renamed to the host its events name. Its own IP is
  unknown, so machines that reach it by IP show a separate node, unless that host
  was also collected.
- Linux `auth.log` lines have no year. When the engine cannot place them in time,
  those logons still count but stay off the timeline and out of chains.

## For contributors

The edges are built in `core/lateral.py` and the page in `core/lateral_report.py`.
Hosts are matched through each machine's `art_machine_info.json` (names, FQDNs,
IPs; a trailing `$` is dropped). Accounts are normalised to `DOMAIN\user` with
the domain cut to its first label, so one account written several ways is one
node. Edges are grouped by `(src, dst, user, logon_type, event_id)`.
`brute_success` is keyed by source, target **and** account, so a shared jump host
does not trip it. Every category and reason has its hover text in `CAT_DESC` /
`REASON_DESC`, and a test fails if one is missing. Usernames come from logs an
attacker can write to: the embedded JSON is escaped.
