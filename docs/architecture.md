# Architecture

ravenring is one binary in plain Go with no dependencies. A packet goes
through the same steps whether it comes from a file, a file that is still
growing, an upload or the built-in demo.

```mermaid
flowchart TB
    subgraph input
        F[file or stdin] --> PR[pcap.Reader<br/>pcap, pcapng]
        G[growing file] --> FO[pcap.Follow] --> PR
        U[upload] --> PR
        DM[demo.Frames]
    end
    PR --> CA[capture.Capture]
    DM --> CA
    CA --> DE[packet.Decode<br/>link, IPv6, extension chain]
    DE --> RE[packet.Reassembler]
    RE --> AU[audit.Auditor]
    AU --> ND[ndp.Parse<br/>message, options, checksum]
    PO[policy.Policy] --> AU
    AU --> V[views<br/>routers, prefixes, neighbors, findings]
    V --> RP[report<br/>table, json, markdown]
    V --> SV[server<br/>JSON API, SSE, panel]
```

| Package | Role |
|---|---|
| `internal/pcap` | Reads classic pcap and pcapng, both byte orders and every timestamp resolution; `Follow` turns a file being written into a stream. |
| `internal/packet` | Decodes Ethernet (with VLAN tags), BSD loopback, raw IPv6 and Linux cooked captures down to IPv6, walks the extension header chain, reassembles fragments, and builds frames for tests and the demo. |
| `internal/ndp` | Parses and builds the five Neighbor Discovery messages and their options, and checks the ICMPv6 checksum over the pseudo header. |
| `internal/policy` | Reads, checks and writes policy files. |
| `internal/audit` | The engine: keeps the routers, prefixes and neighbors of a link and raises findings. |
| `internal/capture` | Ties a source of packets to an auditor; safe for the server to read while packets arrive. |
| `internal/report` | Writes the views as a table, JSON or Markdown. |
| `internal/server` | The JSON API, the change stream and the embedded panel. |
| `internal/demo` | A three-minute link with two routers, eighteen hosts and every attack ravenring knows. |

## From frame to message

`packet.Decode` strips the link layer, refuses IPv4 and anything shorter
than it claims, trims Ethernet padding to the IPv6 payload length and
walks the extension headers: hop-by-hop, routing, destination options,
mobility and authentication headers are recorded in `Ext` and skipped. A
fragment header stops the walk.

Fragments go to the reassembler, keyed by source, destination and
identification. A datagram is complete when the pieces cover it from zero
to the last fragment without a gap; the chain after the fragment header is
then walked again, so an advertisement that only appears in the second
fragment is still found. Overlapping fragments drop the datagram, as
RFC 5722 asks, and so do datagrams older than 60 seconds or larger than
65 535 bytes. At most 1 024 datagrams wait at once; the oldest goes first.

`ndp.Parse` reads the ICMPv6 header and the fixed part of each message,
then the options. Each option's length is checked against what is left; a
zero length ends the parse and marks the message malformed. Known options
are decoded (source and target link-layer address, prefix information,
redirected header, MTU, nonce, route information, recursive DNS server,
DNS search list, captive portal, PREF64); others are listed by type.

## The engine

`audit.Auditor.Feed` takes one decoded packet. ICMPv6 messages that are
not Neighbor Discovery are counted and dropped. For the rest:

1. **Hop limit.** Neighbor Discovery must arrive with hop limit 255, which
   proves it was sent on the link. Anything lower is `hop-limit`.
2. **Malformed.** A message too short to read is `malformed` and goes no
   further. A bad checksum or broken options is `malformed` too, but what
   could be read is still used, so a broken message cannot hide a rogue
   router.
3. **Dispatch** by type.

### Router advertisements

- The source must be link-local (`not-link-local`); the message must not
  have been fragmented or carry extension headers (`ra-guard-evasion`);
  the frame's source MAC must match the source link-layer address option
  (`mac-mismatch`). When they differ, the frame's MAC is taken as the
  sender: it is the one that cannot be typed into an option.
- **Flood.** The engine counts advertisements in the last second and
  distinct sources in the last ten. More than 20 a second, or more than 10
  sources, is a flood; it ends after ten quiet seconds. During a flood,
  advertisements from sources not yet known are counted but create no
  router, prefix or finding; when a flood is recognised, the routers that
  appeared in the second before it with a single advertisement are folded
  back into it. Known routers are still followed, so a real router keeps
  its timeline through a flood.
- **Identity.** With a policy, an address the policy does not list is
  `rogue-router`. If the policy names a MAC for an address and the
  advertisement came from another one, it is `router-spoof`, or
  `router-kill` when it sets the router lifetime to zero; such an
  advertisement adds a mark to the timeline of the router it named, never
  its values. An allowed router above its `pref` is `high-pref`, and one
  whose MTU, hop limit or flags differ from the policy is `policy-drift`.
  Without a policy, the first router seen is the baseline: every other
  router is `new-router`, and a known router speaking from a new MAC is
  impersonated in the same way.
- **Contents.** Prefixes outside the policy are `rogue-prefix`, DNS servers
  and search domains outside it `rogue-dns`. A prefix with a valid
  lifetime of zero is `prefix-kill`; a preferred lifetime above the valid
  one is `bad-lifetimes`; an MTU below 1280 is `bad-mtu`.
- **Consistency.** RFC 4861 section 6.2.7 asks routers on one link to agree.
  Each listed router's advertisement is compared with the latest of every
  other: hop limit, MTU, the managed and other flags, and the flags of a
  prefix both announce. Disagreement is `inconsistent`.
- A router lifetime of zero from the router itself is `router-leaving`.

Each router keeps its latest advertisement, its MACs, the gaps between
its advertisements (median, minimum, maximum), the settings that changed
and up to 400 points for the timeline, each with the worst finding it
raised.

### Neighbors

- **Ownership.** Each address is bound to the MAC that last answered for
  it. A neighbor advertisement with the override flag from another MAC
  within five minutes is `na-spoof`, against the newcomer; the text names
  both.
- **Duplicate address detection.** A solicitation from the unspecified
  address is a probe. An advertisement for the probed address within two
  seconds is `dad-collision`; one MAC that answers the probes of three or
  more addresses is `dad-dos`.
- An advertisement with the router flag from an address that never sent a
  router advertisement is `na-router`; a redirect from one is `redirect`.
- More than 50 router solicitations within ten seconds is `rs-storm`.

Every address seen is a neighbor with its scope and the kind of its
interface ID: `eui-64` (built from a MAC, which the API turns back into
that MAC), `low` (a small number, set by hand or DHCPv6) or `random`.

### Findings

A finding is a code, a subject and a sentence. A second occurrence with
the same code and subject raises its count and moves its last time rather
than adding a row. The views sort findings worst first, then latest.

The verdict of a link is `attack` when any finding is bad, `attention`
when any is a warning, and `clean` otherwise.

### Limits

| What | At most |
|---|---|
| routers | 256 |
| prefixes | 512 |
| neighbors | 4 096 |
| findings | 512 |
| MACs per router or neighbor | 8 |
| timeline points per router | 400 |
| changes per router | 64 |
| datagrams waiting for reassembly | 1 024 |

When a table is full, new entries are counted as dropped; what is already
there keeps being updated.

## Policy

A policy is a text file, one statement per line, `#` for comments.
`policy.Load` reads it strictly and reports the first problem as
`file:line: message`: a router address that is not link-local, a prefix
with host bits set, an MTU below 1280, a hop limit outside 1 to 255, a
repeated router.

`Auditor.Learn` writes a policy from what was seen: every router with no
finding against what it sent itself (not in the policy, off the link,
hidden from RA guard, a broken message or MTU), with its MAC when it used
only one and the highest preference of its clean advertisements; the
prefixes with a valid lifetime, DNS servers and domains those routers
announced last; and the MTU, hop limit and flags when they all agreed.

## The panel

The server embeds `internal/server/ui`: one HTML page, a stylesheet and
two scripts, served under a content security policy that allows nothing
from elsewhere and nothing inline.

| Route | Returns |
|---|---|
| `GET /api/meta` | version, mode, whether uploads are on and a policy is set, the captures |
| `GET /api/captures`, `POST /api/captures?name=` | the captures; add one from the request body |
| `GET /api/captures/{id}` | summary, routers, prefixes and findings |
| `GET /api/captures/{id}/routers/{addr}` | one router with the findings against it |
| `GET /api/captures/{id}/neighbors[/{addr}]` | the neighbor table, or one neighbor with its findings |
| `GET /api/captures/{id}/learn` | a policy drafted from the capture |
| `GET /api/captures/{id}/report?format=` | the audit as Markdown, JSON or text |
| `GET /api/policy`, `POST /api/policy/check` | the policy in force; check a policy text |
| `GET /api/checks` | the catalog of findings |
| `GET /api/stream` | server-sent events when a capture changes, at most twice a second |

The page redraws when the stream says the capture it shows has changed,
at most every two seconds, and never while someone types.

## The demo

`internal/demo` builds a link on 2001:db8:10::/64 from frames, with fixed
random seeds so every run is the same. The gateway fe80::1 advertises every
four seconds and retires an old prefix halfway through; a standby router
fe80::2 advertises with low preference and briefly a different MTU;
eighteen hosts join with duplicate address detection and then talk.
Between them an intruder:

| Time | What |
|---|---|
| 45 s | advertises fe80::bad with high preference, its own prefix and DNS server |
| 80 s | withdraws the gateway three times in its name |
| 90 s | floods 400 advertisements from made-up addresses and MACs |
| 110 s | sends advertisements in two fragments behind destination options |
| 125 s | claims the gateway's global address with override |
| 140 s | answers the duplicate address detection of three new hosts |
| 155 s | a workstation sets the router flag |
| 160 s | sends a redirect |
| 170 s | an advertisement arrives from off the link, from a global address |
| 172 s | advertises in the standby's name from its own MAC |

`demo_test.go` checks that each of them is found, and that the legitimate
routers keep their own values throughout.
