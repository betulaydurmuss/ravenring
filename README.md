<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
  <img alt="ravenring" src="docs/assets/wordmark-light.svg" width="460">
</picture>

IPv6 Neighbor Discovery audit: reads packet captures, lists the routers that advertised on a link and what they handed out, and finds rogue router advertisements and the attacks that ride on Neighbor Discovery.

[![ci](https://github.com/betulaydurmuss/ravenring/actions/workflows/ci.yml/badge.svg)](https://github.com/betulaydurmuss/ravenring/actions/workflows/ci.yml)
[![codeql](https://github.com/betulaydurmuss/ravenring/actions/workflows/codeql.yml/badge.svg)](https://github.com/betulaydurmuss/ravenring/actions/workflows/codeql.yml)
![Go 1.25](https://img.shields.io/badge/go-1.25-6d28d9)
[![MIT](https://img.shields.io/badge/license-MIT-71717a)](LICENSE)

## What it does

On an IPv6 link, hosts learn their default router, their prefixes and
often their DNS servers from router advertisements, and find each other
with neighbor solicitations and advertisements. None of it is
authenticated. Any machine on the link can announce itself as a router,
withdraw the real one, hand out its own prefix and DNS server, or answer
for another host's address.

ravenring reads a pcap or pcapng file, decodes every ICMPv6 Neighbor
Discovery message (router solicitation and advertisement, neighbor
solicitation and advertisement, redirect) with all of their options, and
builds three tables:

- **routers**: each source of advertisements with its MAC, every field and
  option of its latest advertisement, how often it advertises, what changed
  between advertisements, and the advertisements others sent in its name;
- **prefixes**: every prefix announced, by whom, with its lifetimes, and
  whether it was withdrawn;
- **neighbors**: every address seen in Neighbor Discovery, the MACs that
  spoke for it, the kind of interface ID (EUI-64, low, random) and its
  duplicate address detection.

It checks them against a **policy** that names the routers allowed on the
link and what they may hand out, and raises **findings**: 25 checks, from
a router not in the policy to an advertisement hidden behind fragments so
that RA guard on a switch cannot see it.

ravenring only reads files. It never opens a capture device and never sends
a packet. It has no dependencies beyond the Go standard library.

## Architecture

```mermaid
flowchart LR
    F[pcap / pcapng<br/>file, upload, growing file] --> R[pcap reader]
    D[demo link] --> C
    R --> C[capture]
    C --> X[packet<br/>link, IPv6, extension headers]
    X --> Q[reassembly<br/>fragments]
    Q --> N[ndp<br/>messages, options, checksum]
    N --> A[audit<br/>routers, prefixes, neighbors]
    P[policy] --> A
    A --> O[report<br/>table, json, markdown]
    A --> S[panel<br/>API + SSE]
```

How each check decides, the flood handling and the policy format are
described in [docs/architecture.md](docs/architecture.md).

## Screenshots

The link at a glance. Each lane is a router and each tick one
advertisement, as tall as the router lifetime it announced: violet when
nothing was wrong, amber for a warning, red for a serious finding, a ring
for a lifetime of zero. The shaded band is a flood of 400 advertisements
from made-up addresses, counted but kept out of the tables.

![Overview](docs/screenshots/overview.png)

One router: its latest advertisement field by field, its own timeline,
what changed and the findings against it. Three advertisements in the
gateway's name came from another MAC and withdrew it as default router.

![A router](docs/screenshots/router.png)

Findings, worst first. Each opens to what it means and what to do.

![Findings](docs/screenshots/findings.png)

<details>
<summary>Routers, prefixes, neighbors, policy and captures</summary>

![Routers](docs/screenshots/routers.png)
![Prefixes](docs/screenshots/prefixes.png)
![Neighbors](docs/screenshots/neighbors.png)
![Policy](docs/screenshots/policy.png)
![Captures](docs/screenshots/captures.png)

</details>

## Install

```sh
go install github.com/betulaydurmuss/ravenring/cmd/ravenring@latest
```

Or download a binary from the [releases](https://github.com/betulaydurmuss/ravenring/releases).

## Usage

```sh
# Audit a capture against the routers you expect
ravenring audit -policy link.policy capture.pcapng

# Only the serious findings, as Markdown for a ticket
ravenring audit -policy link.policy -level bad -format markdown capture.pcap > audit.md

# Fail a CI step or a cron job when anything serious turns up
ravenring audit -policy link.policy -fail-on bad capture.pcap

# Without a policy the first router seen is the baseline
ravenring audit capture.pcap

# The routers, one router in full, and the neighbor table
ravenring routers capture.pcap
ravenring router -ip fe80::1 capture.pcap
ravenring neighbors -format json capture.pcap

# Draft a policy from a capture of a healthy link, then check it
ravenring learn -o link.policy healthy.pcap
ravenring policy -check link.policy

# Every finding ravenring can raise
ravenring checks

# The panel, on files, on a file tcpdump is still writing, or on the demo
ravenring serve -policy link.policy capture.pcap other.pcapng
ravenring serve -follow -policy link.policy /tmp/nd.pcap   # with: tcpdump -i eth0 -w /tmp/nd.pcap 'icmp6 or ip6[6] = 44'
ravenring serve -demo                                      # http://127.0.0.1:8762/

# Write the demo capture and its policy to look at in other tools
ravenring demo -o demo.pcap -policy-out demo.policy
```

Flags come before file names.

```
$ ravenring audit -policy demo.policy -limit 4 demo.pcap
demo.pcap  ethernet  1222 frames over 2m58s, policy demo.policy: under attack
4 routers (2 not in the policy), 3 prefixes, 41 neighbors; 498 RA, 54 RS, 187 NS, 156 NA, 1 Redirect; 400 flood advertisements not kept
findings: 14 bad, 7 warn, 0 info

LEVEL  FINDING         SUBJECT           SEEN  LAST      DETAIL
bad    mac-mismatch    fe80::2           1     09:02:52  fe80::2 sent its advertisement from 00:00:5e:00:53:ee but names 00:00:5e:00:53:02 as its link-layer address.
bad    router-spoof    fe80::2           1     09:02:52  An advertisement in the name of standby came from 00:00:5e:00:53:ee, not 00:00:5e:00:53:02.
bad    hop-limit       2001:db8:dead::1  1     09:02:50  RA 2001:db8:dead::1 arrived with hop limit 61 instead of 255.
bad    not-link-local  2001:db8:dead::1  1     09:02:50  2001:db8:dead::1 sent a router advertisement from a non-link-local address.
```

```
$ ravenring routers -policy demo.policy demo.pcap
ROUTER            NAME     MAC                STATUS    RAS  INTERVAL  LIFETIME  PREF    PREFIXES                           WORST
fe80::1           core-gw  00:00:5e:00:53:01  allowed   63   3.7s      1800s     medium  2001:db8:10::/64, 2001:db8:9::/64  bad
fe80::2           standby  00:00:5e:00:53:02  allowed   18   10.0s     600s      low     2001:db8:10::/64                   bad
fe80::bad         -        00:00:5e:00:53:ee  unlisted  12   3.1s      1800s     high    2001:db8:bad::/64                  bad
2001:db8:dead::1  -        00:00:5e:00:53:01  unlisted  1    -         1800s     medium  -                                  bad
```

### Policy

```
# Routers allowed to advertise, by link-local address.
router fe80::1 mac 00:00:5e:00:53:01 name core-gw pref medium
router fe80::2 mac 00:00:5e:00:53:02 name standby pref low

# What they may hand out.
prefix 2001:db8:10::/64
dns 2001:db8:10::53
domain corp.example

# What every advertisement must say.
mtu 1500
hoplimit 64
managed no
other yes
```

| Statement | Meaning |
|---|---|
| `router ADDR [mac MAC] [name NAME] [pref low\|medium\|high]` | a router allowed to advertise; with `mac`, advertisements in its name from another MAC are impersonation; `pref` is the highest preference it may use (high by default) |
| `prefix PREFIX` | a prefix routers may announce; longer prefixes inside it are allowed too |
| `dns ADDR`, `domain NAME` | recursive DNS servers and search domains routers may hand out |
| `mtu N`, `hoplimit N` | values advertisements must carry when they carry one |
| `managed yes\|no`, `other yes\|no` | the DHCPv6 flags advertisements must carry |

Everything but `router` is optional; a policy with only routers checks only
who advertises. `ravenring learn` writes a draft from a capture, leaving
out every router with a finding against what it sent itself.

### Findings

| Level | Code | Raised when |
|---|---|---|
| bad | `rogue-router` | a router not in the policy advertises |
| bad | `router-spoof` | an advertisement in an allowed router's name comes from another MAC |
| bad | `router-kill` | such an advertisement sets the router lifetime to zero |
| bad | `ra-flood` | advertisements arrive faster than any router sends them, or from many sources at once |
| bad | `ra-guard-evasion` | an advertisement is fragmented or sits behind extension headers |
| bad | `rogue-prefix`, `rogue-dns` | a prefix, DNS server or search domain is not in the policy |
| bad | `hop-limit` | Neighbor Discovery arrives with a hop limit below 255, so from off the link |
| bad | `not-link-local` | a router advertisement comes from a global address |
| bad | `mac-mismatch` | the frame's source MAC and the link-layer address option disagree |
| bad | `na-spoof` | two MACs take turns claiming one address with the override flag |
| bad | `dad-dos` | one MAC answers the duplicate address detection of several hosts |
| warn | `high-pref`, `policy-drift` | an allowed router uses a higher preference or other values than the policy says |
| warn | `new-router` | without a policy, a router other than the first appears |
| warn | `inconsistent` | routers disagree about the MTU, hop limit, DHCPv6 flags or a prefix's on-link and autonomous flags |
| warn | `prefix-kill`, `bad-lifetimes`, `bad-mtu` | a prefix is withdrawn, its preferred lifetime exceeds the valid one, or the MTU is below 1280 |
| warn | `dad-collision` | an address is defended while a host checks it |
| warn | `na-router`, `redirect` | a host that is not a router sets the router flag or sends a redirect |
| warn | `malformed` | a message has a bad checksum or broken options |
| info | `router-leaving`, `rs-storm` | a router withdraws itself, or hosts send many solicitations |

`ravenring checks` lists them with what each means and what to do.

### Formats and links

Classic pcap (microsecond and nanosecond, both byte orders) and pcapng with
several interfaces and timestamp resolutions. Ethernet (with VLAN tags),
BSD loopback, raw IPv6, Linux cooked captures v1 and v2. Fragmented
messages are reassembled. A filter such as `icmp6 or ip6[6] = 44` keeps
files small and still catches fragmented advertisements.

### Container

```sh
docker build -t ravenring .
docker run --rm -p 127.0.0.1:8762:8762 -e RAVENRING_TOKEN=change-me ravenring
```

The image runs the demo. [deploy/docker-compose.yml](deploy/docker-compose.yml)
serves the captures in a folder instead, read-only, against the policy
beside them, with uploads off.

## Limits

ravenring sees what the capture saw. A capture from one switch port shows
only the multicast and the traffic of that port, so an attack between two
other hosts may not appear. Without a policy it can only compare routers
with the first one it saw; a rogue router that was already there when the
capture started becomes the baseline. MAC addresses can be forged, so a
`mac` in the policy catches careless impersonation, not a careful attacker
who copies both addresses; the timeline of such a router still shows two
interleaved rhythms.

## Security note

ravenring reads untrusted files: every length is checked before use, and
routers, prefixes, neighbors, findings and fragments waiting for
reassembly are all bounded. The panel listens on loopback by default; any
other address needs `-listen-any` and a token. Uploads are size-limited
and can be turned off with `-max-upload 0`. The demo uses only
documentation prefixes (2001:db8::/32) and MAC addresses
(00:00:5e:00:53:00/24). See [SECURITY.md](SECURITY.md).

## License

MIT, Copyright (c) 2026 Betülay Durmuş. See [LICENSE](LICENSE).
