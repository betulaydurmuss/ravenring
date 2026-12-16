# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[security advisories](https://github.com/betulaydurmuss/ravenring/security/advisories/new)
rather than a public issue.

## What ravenring touches

- It is passive. It only reads capture files: the ones named on the command
  line, standard input for `audit -`, and files uploaded through the panel.
  It never opens a socket to capture, probe or send packets, and it writes
  nothing except the files `ravenring demo` and `ravenring learn -o` are
  asked to create.
- Capture files are untrusted input, and a hostile link is exactly what
  they record. Every length is checked before it is used: a record larger
  than 256 KiB, an option with a length of zero, an extension header that
  runs past the packet or a checksum that does not add up stops that
  packet or becomes a `malformed` finding, never a large allocation or a
  panic. The decoders are covered by tests with cut and malformed frames.
- Fragments are reassembled to find advertisements hidden from RA guard.
  At most 1 024 datagrams wait at once, each for 60 seconds and up to
  65 535 bytes; overlapping fragments drop the whole datagram.
- Memory is bounded per capture: at most 256 routers, 512 prefixes, 4 096
  neighbors and 512 findings. A flood of advertisements from made-up
  addresses is counted, not stored.
- Policy files are parsed strictly; a bad line is reported with its file
  and line number and nothing is loaded.

## The panel

- A capture shows the addresses and routers of a link. The panel listens on
  `127.0.0.1:8762`. An address outside loopback needs `-listen-any`, and
  then also a token (`-token` or `$RAVENRING_TOKEN`).
- With a token set, every API request must carry it as a bearer header or a
  `token` query parameter, compared in constant time. `/healthz` and the
  static page are the only open routes; the page asks for the token.
- Uploads are limited by `-max-upload` (256 MiB by default) and can be
  turned off with `-max-upload 0`. An upload that is not a capture is
  refused before anything is kept. Uploaded names are reduced to letters,
  digits, dot, dash and underscore. The policy check takes at most 64 KiB.
- Addresses, names and domains are shown as text, never as HTML, and the
  pages are served under a strict content security policy: scripts and
  styles come from the binary itself, nothing inline, no third-party hosts.
