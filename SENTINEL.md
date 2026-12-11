# Sentinel Desk

A separate PyQt6 desktop program for Windows host inspection and passive network triage. The original proxy entry points remain available. Requires Python 3.11 or newer; Windows 10/11 is the target platform.

For the standalone **SentinelDesk.exe**, compilation steps, automatic Windows proxy behavior, tenant profiles and offline/online operation, see [BUILD_WINDOWS.md](BUILD_WINDOWS.md).

## Start

```powershell
cd D:\python_scripts
python -m venv .venv-sentinel
.\.venv-sentinel\Scripts\python.exe -m pip install -e .
.\.venv-sentinel\Scripts\python.exe -m sentinel
```

After setup, double-click **Sentinel Desk.cmd**. Alternatively run `./run_sentinel.ps1`, or `./run_sentinel.ps1 -Demo` for synthetic data without starting collectors. If your PowerShell policy prevents running scripts, use the Python command above. Installing the package also creates the `sentinel-desk` command in the environment's Scripts directory.

1. Click **Start monitoring** for process inventory, CPU/memory rules and the connections table. CPU percentages are normalized to total machine capacity and warm up over the first two samples. The built-in CPU rule requires three consecutive high samples. Protected processes that could not be inspected are reported in the status bar. Process identities include PID and creation time; a parent identity is recorded only when its PID and creation time can be verified and the parent predates the child.
2. Processes with masquerading, encoded-shell or Office-child-shell flags automatically queue their executables for background binary inspection. Double-click any other process to inspect its executable, or use **Inspect & import → Inspect binary**. This reads and hashes the file and invokes Windows Authenticode verification without executing the binary. **Scan folder** checks up to 200 candidate files and 10,000 directory entries, skipping symlinks and junctions. File size is capped at 256 MiB. Cancellation takes effect between files; a signature operation has a 20-second timeout.
3. Install [Npcap](https://npcap.com/#download) for live packet capture, as required by [Scapy on Windows](https://scapy.readthedocs.io/en/latest/installation.html). Use **List capture interfaces**, copy the interface ID to **Settings**, then start capture while host monitoring is running. Permissions depend on the Npcap installation; administrator access may be necessary. The UI reports driver, interface and capture failures. You can inspect PCAP/PCAPNG files without live capture privileges.
4. Start the companion proxy on `127.0.0.1:8890`. Windows HTTP/HTTPS proxy configuration for the current user is enabled automatically; its prior settings are restored on stop. The proxy reuses `proxy_common.py` and checks HTTP credential metadata through the same rule engine. It records HTTPS CONNECT destinations, while TLS stays encrypted. Stopping monitoring also stops capture and the companion proxy. Applications that ignore Windows proxy settings can still require their own configuration. See the build guide for crash recovery and trusted-domain exceptions.
5. Select a finding to read evidence, the reason for the rule, repeat counts and the next step. Where telemetry supports it, **Investigation context** shows process ancestry, related event provenance and exact-socket process attribution. Filter by category, severity or text. **Export report** writes a JSON snapshot of retained findings and their bounded investigation context. The **Activity** tab retains recent collector status and error messages in memory.

## Deferred AI

AI inference and network integrations are unimplemented in this release. The desktop AI control is disabled, and the packaged `DeferredAIReviewer` raises `NotImplementedError` in both reserved offline and online modes.

The application, rules, local tenant database and binary inspection work offline. Available network access allows the proxy to reach online destinations. Neither case requires an AI model or cloud account. Future local inference and online-provider adapters can implement the `AIReviewer` contract.

No AI SDK, credentials, model weights or AI requests are included. Legacy `ai_url` and `ai_model` settings are accepted for migration compatibility and ignored.

## What is detected

The initial 12 rules cover sensitive Windows process names outside expected directories, encoded PowerShell flags, Office spawning a shell, sustained CPU use, large resident memory, signature hash mismatch, unsigned files in commonly user-writable locations, binary masquerading, possible TCP port scans, visible HTTP Basic/Bearer credentials, and long DNS labels.

These are heuristics, not malware classification. Performance alerts have their own category. Unsigned binaries, encoded commands and DNS anomalies can be legitimate. A valid signature does not establish safety. Binary signature/hash checks run for suspicious process executables, files selected for inspection, and files included in a folder scan; they do not automatically hash every running executable. Automatic inspection is once per path per monitoring session, with a 128-file queue and 512-path scheduling limit. Stop and restart monitoring to recheck a changed executable automatically.

Live inspection decodes individual IPv4/IPv6 packets, TCP/UDP ports, TCP flags, DNS queries and HTTP header indicators. It does not reconstruct TCP streams, reassemble fragmented traffic, decrypt TLS/QUIC, parse every protocol or perform antivirus emulation. A credential header split across packets can be missed; the companion proxy sees complete HTTP headers for clients using it. The port-scan rule looks for 20 unique destination ports from one source to one destination over 10 seconds. PCAP import uses recorded packet times and stops at 100,000 packets. Live packet attribution is attempted only when the OS reports a process-owned socket and the complete protocol/local/remote endpoint tuple matches within 30 seconds. DNS queries can be associated with that process under the same conditions; DNS name or IP matches alone are never enough. Windows permission restrictions, short-lived or unconnected UDP sockets, NAT/interface address differences and sampling gaps can prevent attribution. Missing ownership remains unavailable rather than guessed.

There is no external reputation feed bundled. Add your own trusted IP, domain or SHA-256 indicators with custom rules. Starting/stopping the proxy changes/restores current-user Windows proxy settings. No automatic blocking, process termination, quarantine or startup registration is performed.

## Modules and extension points

```text
sentinel/
  models.py                Observation provenance, process identity, evidence and finding contracts
  config.py                validated per-user JSON settings
  collectors/
    processes.py           psutil inventory, parent identities and verified socket ownership
    binaries.py            bounded PE/hash/signature inspection with LRU cache
    packets.py             Scapy capture, decoder and streaming PCAP reader
    proxy.py               existing proxy adapter and metadata extraction
  correlation.py           bounded ancestry, exact-socket attribution and investigation context
  rules.py                 declarative predicate evaluation; no eval or scripts
  default_rules.json       built-in detections
  service.py               collection-independent orchestration and exclusions
  store.py                 bounded aggregation and atomic report export
  tenants.py               SQLite organization profiles, scoped history and sessions
  domains.py               domain validation and exception matching
  windows_proxy.py         WinINet adapter, ownership, snapshot/restore and recovery
  ai.py                    disabled offline/online AI extension contract
  ui/workers.py            queued collector/task threads
  ui/window.py             PyQt6 views, settings and active tenant orchestration
  ui/profiles.py           tenant management and trusted-domain controls
  __main__.py              GUI and headless entry points
```

Collectors emit immutable `Observation` records with source and timestamp provenance; `InspectionService` applies exact executable-path exclusions, performs deterministic correlation, evaluates enabled rules and records findings. Process ancestry links use both PID and creation time. The correlator joins network packets to OS-owned connections only by exact protocol and local/remote endpoint tuples inside a bounded 30-second window; it handles packets arriving before socket snapshots and refuses ambiguous owners. `FindingStore` aggregates by rule, kind and subject, retaining 2,000 findings and 2,000 recent observations. The network tab shows the most recent 500 network observations still retained. Security findings persist bounded, allowlisted evidence summaries in their existing tenant-scoped JSON payload; there is no schema migration. Command-line strings are inspected only transiently for derived flags and are not included in observations or investigation summaries.

The monitor worker has a 4,096-observation capture queue, drains at most 500 observations per cycle and reports dropped observations under load. A dedicated binary worker prevents signature checks from delaying host sampling. Raw payloads are not retained. Process command lines are inspected only for derived flags and are discarded. The GUI thread owns service/store/database mutation; workers communicate through queued signals. Manual file/PCAP tasks are serialized separately from monitoring. Closing requests cooperative cancellation and waits without destroying running Qt threads.

To add a collector, implement an adapter that emits `Observation(kind, subject, data)` and wire it into a worker. To add another observation kind, extend the rule schema's accepted kind list. Future AI providers can implement `AIReviewer.review` with a dedicated data-sharing UI. Core detection and headless binary inspection do not require Qt imports. Persistent services require an explicit tenant ID; all finding and session repository queries are tenant-scoped. Tenant switching is disabled until collectors and tasks stop.

## Custom rules

Copy `sentinel/default_rules.json` to a personal file, add rules, and set **Rules JSON** in Settings. A custom file replaces the built-in set; copy the defaults if you want to keep them. Rules support an `all` list of conditions, with `eq`, `gt`, `gte`, `in`, case-insensitive `contains`/`endswith`, and IP `cidr`. All conditions must match. Unknown/missing observation fields do not match. There is no arbitrary code or regular expression execution in rules.

Example domain rule:

```json
{
  "id": "LOCAL-DNS-001",
  "kind": "packet",
  "severity": "high",
  "category": "security",
  "title": "Locally blocked domain",
  "explanation": "The DNS query matches an indicator maintained by the operator.",
  "recommendation": "Verify the indicator and investigate the originating application.",
  "all": [{"field": "dns_query", "op": "eq", "value": "blocked.example"}]
}
```

For subdomains, add a separate rule using `endswith` with `.blocked.example` (the leading dot avoids matching unrelated suffixes). IP indicators can match `src_ip`/`dst_ip` using `cidr`; binary indicators can match `sha256` using `eq` or `in`. Settings also support disabled rule IDs and exact, case-insensitive executable-path exclusions. Exclusions apply before storage for process/binary observations; they do not hide packet traffic. Per-tenant settings are stored in `%LOCALAPPDATA%\SentinelDesk\tenants.sqlite3`. Settings changes affect incoming observations; historical findings remain. Trusted-domain suppression retains observations but prevents new domain-matching packet/proxy findings; Windows bypass mode leaves passive capture rules active.

## Headless use and verification

```powershell
.\.venv-sentinel\Scripts\python.exe -m sentinel --scan C:\Windows\System32\notepad.exe
.\.venv-sentinel\Scripts\python.exe -m sentinel --pcap .\capture.pcap --rules .\my-rules.json
.\.venv-sentinel\Scripts\python.exe -m unittest discover -s tests -v
```

Tests exercise rule validation, exclusions, bounded retention, PE/hash inspection and cache invalidation, disabled AI behavior, packet decoding and scan windows, PCAP limits, the monitored proxy, live process samples, tenant/history separation, proxy restore/recovery through a fake backend, Qt rendering, filtering and worker shutdown. No internet, model, Npcap driver or malicious binaries are required for the tests. Authenticode can also be checked through the headless scan command against a known Windows executable. Its implementation uses Microsoft's [`Get-AuthenticodeSignature -LiteralPath`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature) with the filename passed as environment data.

Tenant profiles, settings, findings and monitoring sessions persist locally in SQLite. Recent observations and activity logs stay in memory except for allowlisted summaries attached to persisted findings. Investigation summaries can contain process names/identities and network endpoints or DNS names; exported findings may also contain executable paths and hashes. Choose an appropriate storage/export destination. Binary inspection caches at most 256 results by file identity metadata for the current session. Local profiles do not provide authenticated server tenancy or remote device management. This is a development triage companion, not a replacement for Windows Defender or endpoint protection. For distributing the desktop app, review [PyQt's GPL/commercial licensing](https://www.riverbankcomputing.com/software/pyqt/intro) and Npcap's redistribution terms.
