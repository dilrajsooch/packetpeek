# PacketPeek

**Offline PCAP triage that flags scans, cleartext credentials, and SYN floods — no Wireshark, no network calls.**

`Python 3.9+` | `stdlib-only runtime` | `pytest (77 tests)` | `100% offline` | `CI-gating exit codes`

---

## The problem

When a capture lands in your lap — a suspicious host, an IDS alert, a "can you look at this pcap?" from a teammate — the reflex is to open Wireshark, click through thousands of packets, and hope you notice something. That is slow, it does not scale, and it does not fit into automation. Worse, some of the tooling people reach for phones home: it resolves hostnames, checks reputation feeds, or uploads samples, which is exactly what you do not want when the capture may contain sensitive or regulated data.

PacketPeek does the boring first pass for you. Point it at a `.pcap`, and it decodes the frames, aggregates per-source behaviour, and hands back a short, ranked list of *why this capture looks suspicious* — each finding with a stable reason code, a severity, and the concrete evidence that triggered it. It never opens a socket, never resolves a name, and never writes anything but its own report. The whole thing is the Python standard library, so it drops into a CI pipeline or an air-gapped forensics box without a dependency tree to vet.

## What it detects

PacketPeek runs five deterministic detections over the decoded packets:

- **Vertical port scan** (`VERTICAL_SCAN`, HIGH) — one source firing bare SYN probes at many distinct ports on a single host. Classic "what services is this box running?" reconnaissance.
- **Horizontal port scan** (`HORIZONTAL_SCAN`, HIGH) — one source probing the *same* port across many distinct hosts. The signature of sweeping a subnet for a specific service (say, every open SSH or SMB).
- **Cleartext protocol usage** (`CLEARTEXT_PROTOCOL`, INFO–MEDIUM) — traffic to FTP, Telnet, HTTP, POP3, or IMAP ports, where credentials and payloads travel unencrypted and are trivially sniffable.
- **Suspicious / backdoor ports** (`SUSPICIOUS_PORT`, HIGH) — traffic to ports historically tied to backdoors, C2, and offensive tooling (Metasploit's 4444, Back Orifice's 31337, NetBus, IRC-based C2, and the 1337 "leet" backdoor).
- **SYN flood** (`SYN_FLOOD`, MEDIUM) — a source that sends a large volume of SYNs to one destination with no ACKs coming back, i.e. half-open connections consistent with a denial-of-service attempt.

Every finding carries a machine-readable **code**, a **severity** (`INFO` / `LOW` / `MEDIUM` / `HIGH`), a human-readable **description**, and structured **evidence** (source, destination, counts, and a deterministic sample of the ports or hosts involved).

On top of the findings, PacketPeek computes a **summary letter grade** (A–F). The score starts at 100 and each finding deducts points by severity (HIGH −30, MEDIUM −15, LOW −6, INFO −2), clamped to 0–100 and mapped to a letter. It is a fast "how alarming is this capture?" signal for a human skimming a batch of results.

For automation, the same run is available as **structured JSON** (`--json`), and the **process exit code gates CI**: `0` when nothing meets your severity bar, `1` when something does, `2` for a usage or parse error.

## Architecture

PacketPeek is a small, layered pipeline — each stage does one job and hands a clean value object to the next:

```
.pcap file
   │
   ▼
pcap.PcapReader ──► libpcap global header + per-record iteration
   │                (all four magic variants; truncation-tolerant)
   ▼
decode.* ─────────► Ethernet II → IPv4 → TCP/UDP header decoders
   │                (each returns a dataclass, or None on a bad layer)
   ▼
models.Packet ────► normalised 5-tuple + TCP flags + length
   │
   ▼
analyze.Analyzer ─► single-pass aggregation → five detection rules
   │                → sorted, deduplicated Finding list
   ▼
grade.grade_findings ─► score + letter + per-severity counts
   │
   ▼
cli ──────────────► text table or JSON, plus the gating exit code
```

- **`pcap.py`** reads the classic libpcap format in all four byte-order / timestamp-resolution variants (little/big-endian × microsecond/nanosecond). A truncated tail — a short record header, cut-off record data, or an implausible capture length mid-stream — stops iteration *gracefully*: the offending tail is counted and reported, and every cleanly parsed record before it is preserved. Only a malformed global header raises `PcapError`.
- **`decode.py`** decodes Ethernet II (transparently unwrapping a single 802.1Q VLAN tag), IPv4 (trimming to the IP total-length so Ethernet padding is not mistaken for transport data), and TCP/UDP headers. Any layer that is truncated or not the expected protocol returns `None` rather than throwing, so one bad packet never aborts a capture.
- **`analyze.py`** folds every packet into per-source aggregation state in a single pass, then evaluates the five rules. It is fully deterministic: each finding is emitted at most once per distinct rule/source/target tuple, evidence samples are sorted, and the final list is ordered by descending severity then rule code.
- **`grade.py`** turns the findings into the numeric score, letter, and severity histogram.
- **`rules.py`** holds every tunable in one place — severity ordering, rule codes, default thresholds, the cleartext port table, and the backdoor port catalogue — so the tool's behaviour is transparent and overridable from the CLI.
- **`cli.py`** wires it together, renders the two output formats, and translates findings into the exit code.

**Detection model.** The scan and flood detections key on the *bare SYN* (SYN set, ACK clear), which is what a connection attempt looks like before a handshake completes — so a source touching many ports (vertical), many hosts on one port (horizontal), or one host many times without any returning ACK (flood) stands out from normal established traffic. The cleartext and suspicious-port detections key on the destination port of a flow. Nothing depends on packet ordering or timing windows, which keeps results reproducible across runs and across the CI matrix.

## Install

Requires Python 3.9 or newer. The runtime has **no third-party dependencies** — install just registers the `packetpeek` command.

```bash
python3 -m pip install -e .
```

You can also run it straight from a checkout without installing:

```bash
python3 -m packetpeek path/to/capture.pcap
```

## Usage

Analyze the bundled sample capture:

```bash
python3 -m packetpeek sample_data/sample.pcap
```

```text
PacketPeek 0.1.0 — sample_data/sample.pcap
============================================================
Packets parsed: 26    Flows: 22    Skipped: 0    Truncated: 0
Grade: F (40/100)
Findings: 3  [HIGH:1  MEDIUM:2  LOW:0  INFO:0]

CODE                 SEVERITY TITLE                        EVIDENCE
-------------------------------------------------------------------
VERTICAL_SCAN        HIGH     Vertical port scan           src=10.0.0.66 dst=10.0.0.10 port_count=20 sample_ports=20,2…
CLEARTEXT_PROTOCOL   MEDIUM   Cleartext protocol (FTP)     protocol=FTP dst_port=21 flow_count=1
CLEARTEXT_PROTOCOL   MEDIUM   Cleartext protocol (Telnet)  protocol=Telnet dst_port=23 flow_count=2
```

That run exits `1`, because a HIGH finding meets the default `--fail-on high` bar — which is exactly what makes it useful as a CI gate.

Emit structured JSON for machine consumption:

```bash
python3 -m packetpeek --json sample_data/sample.pcap
```

```json
{
  "capture": "sample_data/sample.pcap",
  "findings": [
    {
      "code": "VERTICAL_SCAN",
      "description": "10.0.0.66 sent SYN probes to 20 distinct ports on 10.0.0.10 (threshold 15).",
      "evidence": {
        "dst": "10.0.0.10",
        "port_count": 20,
        "sample_ports": [20, 21, 22, 23, 24, 25, 26, 27],
        "src": "10.0.0.66"
      },
      "severity": "HIGH",
      "title": "Vertical port scan"
    }
  ],
  "summary": {
    "finding_count": 3,
    "flows": 22,
    "grade": "F",
    "packets_parsed": 26,
    "score": 40,
    "severity_counts": { "HIGH": 1, "INFO": 0, "LOW": 0, "MEDIUM": 2 },
    "skipped": 0
  }
}
```

*(JSON above is trimmed to a single finding for brevity; the real output lists all three and includes the full summary block.)*

### Tuning and gating

The detection thresholds and the failure bar are all overridable:

```bash
# Be stricter about what counts as a scan, and fail CI on anything MEDIUM+.
python3 -m packetpeek \
  --vertical-threshold 10 \
  --horizontal-threshold 10 \
  --syn-flood-threshold 50 \
  --fail-on medium \
  capture.pcap
```

| Flag | Meaning | Default |
| --- | --- | --- |
| `--json` | Emit structured JSON instead of the text report | off |
| `--fail-on {info,low,medium,high}` | Minimum severity that forces a non-zero exit | `high` |
| `--vertical-threshold N` | Distinct ports (one src → one dst) to flag a vertical scan | `15` |
| `--horizontal-threshold M` | Distinct hosts (one src, one port) to flag a horizontal scan | `15` |
| `--syn-flood-threshold K` | Unanswered SYNs (one src → one dst) to flag a SYN flood | `100` |
| `--version` | Print the version and exit | — |

**Exit codes:** `0` clean (no finding at or above `--fail-on`), `1` findings met the threshold, `2` usage / parse error (missing file, unrecognised pcap magic, etc.).

## Tests

The suite is 77 pytest cases spanning the pcap reader (all four magic variants, truncation handling), the protocol decoders, the detection rules, the grader, and the CLI end-to-end.

```bash
python3 -m pip install -e ".[dev]"
pytest -q
```

```text
77 passed in 0.05s
```

CI runs the same suite on every push and pull request across a **Python 3.9 / 3.11 / 3.12** matrix (`.github/workflows/ci.yml`), so the stdlib-only promise is verified on every supported interpreter.

## Detection reference

| Code | Severity | Meaning | Default threshold |
| --- | --- | --- | --- |
| `VERTICAL_SCAN` | HIGH | One source SYN-probes many ports on one host | ≥ 15 distinct ports |
| `HORIZONTAL_SCAN` | HIGH | One source SYN-probes one port across many hosts | ≥ 15 distinct hosts |
| `SUSPICIOUS_PORT` | HIGH | Flow targets a known backdoor / C2 / tooling port | ports 1337, 4444, 6667, 12345, 31337 |
| `SYN_FLOOD` | MEDIUM | Many unanswered SYNs to one host (no returning ACKs) | ≥ 100 SYNs, 0 ACKs |
| `CLEARTEXT_PROTOCOL` | MEDIUM / LOW / INFO | Flow uses an unencrypted protocol port | FTP 21 (MED), Telnet 23 (MED), HTTP 80 (LOW), POP3 110 (LOW), IMAP 143 (INFO) |

Grade scoring: start at 100, subtract per finding (HIGH −30, MEDIUM −15, LOW −6, INFO −2), clamp to 0–100; A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, else F.

## Ethical & legal note

Only analyze captures you are **authorized** to inspect. Network traffic frequently contains other people's credentials, personal data, and confidential business information; possessing or examining a capture you have no right to is, in many jurisdictions, unlawful regardless of intent.

PacketPeek is designed to make that easy to honour: it is strictly **read-only and offline**. It opens the capture file, reads its own report to stdout, and does nothing else — no active scanning, no probing, no name resolution, no reputation lookups, no telemetry, and no network transmission of any kind. Use it on captures from systems and networks you own or have explicit permission to assess.

## Resume bullet

Ready-to-paste, honest, and specific to what this project actually is:

**Concise (one-liner):**

> Built PacketPeek, an offline stdlib-only Python CLI that triages libpcap captures and flags port scans, cleartext-credential exposure, and SYN floods with explainable reason codes and CI-gating exit codes; 77 pytest cases across a 3.9/3.11/3.12 CI matrix.

**Detailed:**

> Built PacketPeek, an offline, standard-library-only Python CLI that parses libpcap captures (Ethernet II / IPv4 / TCP / UDP via `struct`, all four pcap magic variants, truncation-tolerant) and runs five deterministic detections — vertical/horizontal port scans, cleartext-protocol usage, backdoor/C2 ports, and SYN floods — each emitting a reason code, severity, evidence, and a summary letter grade, with JSON output and CI-gating exit codes; performs zero network calls and is covered by 77 pytest cases in a 3.9/3.11/3.12 GitHub Actions matrix.
