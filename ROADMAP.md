# PacketPeek Roadmap

This roadmap is deliberately grounded. PacketPeek today is a small, focused,
stdlib-only offline triage tool, and the goal is to grow its coverage without
sacrificing the two properties that make it useful: zero network calls and zero
runtime dependencies. Items are ordered by how soon they are realistically
worth doing, not by how exciting they sound.

## Current limitations (honest baseline)

Worth stating plainly so the roadmap reads in context:

- **Link layer:** only Ethernet II (libpcap linktype 1) is decoded; a single
  802.1Q VLAN tag is unwrapped, but Linux cooked, raw IP, 802.11, and other
  link types are skipped and counted, not parsed.
- **Network layer:** IPv4 only. IPv6 and ICMP/ICMPv6 packets are skipped.
- **Transport layer:** TCP and UDP only. No SCTP, no GRE, no tunnelled inner
  packets beyond the VLAN case.
- **Capture format:** classic libpcap only — no pcapng (sections, interface
  blocks, per-packet comments).
- **Detections:** five rules, all keyed on bare-SYN behaviour or destination
  port. No payload inspection, no timing-window / rate analysis, no stateful
  session reconstruction, and no baseline learning.
- **Scale:** the reader streams records, but the analyzer holds per-source
  aggregation state in memory, so very large captures are bounded by available
  RAM rather than by a fixed budget.

## Near-term

Small, self-contained, and squarely within the stdlib-only, offline charter.

- **ICMP decoding + detections.** Decode ICMPv4 and flag ping sweeps
  (echo-request fan-out) and unusual type/code mixes. Low effort, high value —
  ICMP recon is common and currently invisible.
- **IPv6 support.** Decode the IPv6 base header and extension-header chain,
  then feed IPv6 flows through the existing TCP/UDP rules. The detection logic
  is address-family agnostic; this is mostly a decoder addition.
- **MAC / OUI vendor lookup.** Ship a small embedded OUI prefix table and
  annotate hosts with a vendor guess from the Ethernet source MAC — offline,
  no external feed. Helps analysts orient ("is this a printer or a laptop?").
- **Allowlist / suppression flags.** Let users pass known-good sources, ports,
  or flows (e.g. an internal scanner) so expected traffic does not generate
  noise or trip the CI gate.
- **Per-finding first/last timestamps.** The packets already carry timestamps;
  surface a time window in each finding's evidence for faster correlation.

## Medium-term

Larger features that still fit the design, but touch more of the pipeline.

- **pcapng support.** Add a second reader for the pcapng format (section header,
  interface description, enhanced packet blocks) behind the same record
  interface the analyzer already consumes, auto-detected by magic bytes.
- **More detections.**
  - *DNS tunneling* — flag high-entropy or abnormally long QNAMEs and
    excessive TXT-record volume on UDP/53 (requires light DNS payload parsing).
  - *ARP spoofing* — track MAC↔IP bindings and flag conflicting or rapidly
    changing mappings (requires decoding ARP, a new ethertype path).
  - *Beaconing / periodicity* — flag flows with suspiciously regular inter-packet
    timing to the same destination (C2 heartbeat signature).
- **Config file.** A declarative config (thresholds, allowlists, enabled rules,
  per-rule severity overrides) so teams can version their detection policy
  alongside their captures instead of passing long flag lists.
- **Additional output formats.** A SARIF writer so findings render natively in
  code-scanning / security dashboards, and a compact CSV for spreadsheet triage.
- **GeoIP-free enrichment.** Offline-safe context only — RFC 1918 / RFC 6598 /
  loopback / multicast / reserved-range classification of each address, with no
  external database and no lookups. Answers "is this internal or external?"
  without touching the network.

## Long-term

Bigger bets that would meaningfully change how PacketPeek is used at scale.

- **Streaming / bounded-memory analysis.** Rework the analyzer so per-source
  state can be evicted or approximated (e.g. capped sets, sketch structures),
  letting PacketPeek chew through multi-gigabyte captures within a fixed memory
  budget instead of loading everything.
- **Plugin-style detection API.** A documented, stable interface so third
  parties can register additional rules without patching the core — keeping the
  built-in set curated while allowing local extensions.
- **Optional live-capture front end.** A clearly separated, opt-in module that
  reads from a live interface and pipes packets through the same offline
  analyzer. This would be the *only* component permitted to touch a socket, and
  it would stay firewalled from the core so the "zero network calls" guarantee
  of the analyzer itself is never diluted.
- **Correlation across captures.** Aggregate findings from many captures to
  surface a host or subnet that is quietly suspicious across time, rather than
  judging each capture in isolation.

## Non-goals

To keep the tool honest about what it is:

- **Not an IDS/IPS.** No inline blocking, no active response. PacketPeek reads
  captures and reports; it never intervenes in traffic.
- **No phone-home enrichment.** No reputation feeds, threat-intel lookups,
  hostname resolution, or telemetry in the analyzer. Offline is a feature, not
  a limitation to be engineered away.
- **No heavy dependency tree.** New features should prefer the standard library
  and small embedded data tables. Any optional dependency must be genuinely
  optional and must never be required to run the core tool.
