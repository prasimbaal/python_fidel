# Build and run Sentinel Desk on Windows

The build produces `D:\python_scripts\dist\SentinelDesk.exe`, a single-file Windows application containing Python, PyQt6, psutil, Scapy, SQLite support, the built-in rules and the disabled AI extension point. Users do not need Python installed. Build on Windows using the architecture you intend to distribute (this build is Windows x64).

## Compile the EXE

Run these commands in PowerShell:

```powershell
Set-Location D:\python_scripts

# Only needed on a new development machine/environment:
python -m venv .venv-sentinel
.\.venv-sentinel\Scripts\python.exe -m pip install -e .
.\.venv-sentinel\Scripts\python.exe -m pip install -r requirements-build.txt

# Run the checks, then compile:
.\.venv-sentinel\Scripts\python.exe -m unittest discover -s tests -v
.\.venv-sentinel\Scripts\python.exe scripts\build_exe.py
```

Double-click **dist\SentinelDesk.exe** to run it. You can copy this EXE to another compatible Windows PC. It creates its writable data under that Windows user's `%LOCALAPPDATA%\SentinelDesk`, outside the EXE and its temporary extraction directory.

Use `scripts\build_exe.py --clean` after changing Python/tool versions or when you want to discard build caches.

The script invokes [PyInstaller's single-file, windowed build](https://pyinstaller.org/en/stable/usage.html), includes Scapy's dynamically loaded modules and bundles `default_rules.json` at its expected package-relative location. Build output and caches live in `build`, `dist` and `.tmp/pyinstaller-cache`. A single-file bundle extracts its dependencies temporarily at startup; it does not install a Python environment on the destination machine.

The build uses an isolated DLL search path and includes the compiler runtimes supplied with the Qt wheel. A post-build check rejects bundled Windows ICU, UCRT and API-set system DLLs. This prevents unrelated PDF/image/database tools on the developer's PATH from contaminating the EXE. These system libraries are supplied by the destination Windows installation.

For an EXE with a dependency folder and faster startup:

```powershell
.\.venv-sentinel\Scripts\python.exe scripts\build_exe.py --onedir
```

That output is `dist\SentinelDesk\SentinelDesk.exe`. Distribute the **entire** `dist\SentinelDesk` folder for this variant. Build the two variants separately and stop a running EXE before rebuilding it.

## Verify the packaged program

```powershell
$sentinelExe = 'D:\python_scripts\dist\SentinelDesk.exe'
$sentinelCheck = Start-Process -FilePath $sentinelExe `
  -ArgumentList '--self-test D:\python_scripts\.tmp\exe-selftest.json' `
  -WindowStyle Hidden -PassThru -Wait
$sentinelCheck.ExitCode
Get-Content D:\python_scripts\.tmp\exe-selftest.json
```

The self-test loads Qt before Scapy, renders the actual demo UI, writes a PNG beside the JSON, checks the bundled rules, decodes a synthetic packet, reads the current process and opens a temporary tenant database. It does not enable the proxy, capture live traffic or invoke AI. `ok` should be `true` and the exit code should be zero.

Also verify normal Windows desktop startup, including the Windows Qt platform plugin, with isolated tenant data:

```powershell
Start-Process -FilePath $sentinelExe `
  -ArgumentList '--startup-check D:\python_scripts\.tmp\desktop-check.json --data-dir D:\python_scripts\.tmp\desktop-check-data' `
  -WindowStyle Hidden -Wait
Get-Content D:\python_scripts\.tmp\desktop-check.json
```

This briefly opens and closes the normal desktop and writes a PNG. The report should show `ok: true` and `platform: windows`. It does not start monitoring or the proxy. Diagnostic startup failures write `ok: false` and exit instead of waiting in an error dialog. The regular startup error dialog uses the native Windows API, so it still works if Qt fails to load.

You can also open synthetic demo data using `SentinelDesk.exe --demo`. For headless commands in a windowed EXE, specify an output file:

```powershell
Start-Process -FilePath $sentinelExe `
  -ArgumentList '--scan C:\Windows\System32\notepad.exe --output D:\python_scripts\.tmp\binary-report.json' `
  -WindowStyle Hidden -Wait
```

Startup errors are reported in a dialog and written to `%LOCALAPPDATA%\SentinelDesk\startup-error.txt`.

## Offline and online operation

The same EXE works in both cases. Process monitoring, local rules, binary hashing, PCAP import, tenant profiles, history and exports work without an internet connection. Authenticode relies on Windows trust information; offline signature results depend on the local certificate/cache state. The proxy can forward internet requests when a connection is available and local-network requests when their destinations are reachable. No cloud account, login server or network license check is required.

Live capture requires [Npcap installed separately](https://scapy.readthedocs.io/en/latest/installation.html), even with the EXE. Npcap is not bundled or silently installed. A Windows policy that prevents per-user proxy changes can also prevent automatic proxy activation; the app reports this rather than changing machine-wide policy. Applications using their own proxy configuration may need their own setup.

AI remains **unimplemented**. `sentinel/ai.py` packages a disabled configuration/adapter contract with reserved `offline` and `online` modes. Neither mode performs inference or sends requests. No model weights, AI runtime, credentials, Ollama requirement or cloud SDK are bundled. A future offline AI release would require a local inference runtime and model assets; a future online AI release would require a provider, tenant credentials and an explicit data-sharing flow. Changing this stub requires rebuilding the EXE.

## Tenant and proxy use

1. Open **Tenants**, create organizations and record contact details/notes.
2. Stop monitoring and any inspection task, then choose the **Active tenant** at the top.
3. Click **Start monitoring**. Findings and sessions are recorded for that tenant, with this installation's device ID and computer name. This monitors the current PC; it does not connect to a tenant's remote machines.
4. Click **Start proxy :8890**. The app starts the listener, snapshots the current user's WinINet settings, saves a recovery journal, and enables the HTTP/HTTPS Windows proxy automatically. Existing PAC settings are temporarily disabled and restored on stop.
5. While proxying, click **Add to exception…**. Enter an exact domain such as `example.com` or a subdomain pattern such as `*.example.com`. The selected network row's domain is suggested when available. Use **Trusted domains** to list/remove entries and choose either Windows proxy bypass or alert suppression while retaining proxy forwarding. Exact domains and subdomain patterns are separate; add both to cover both.
6. Stop the proxy or monitoring, or close the app normally, to restore the previous Windows configuration. Independently changed Windows settings are preserved. Domain changes apply to new requests/connections; existing tunnels can stay open until closed.

If the process is forcibly terminated while proxying, Windows can temporarily retain a proxy pointing to the stopped listener. Restart the app to recover the saved settings. Alternatively, after closing other Sentinel instances:

```powershell
Start-Process -FilePath $sentinelExe `
  -ArgumentList '--restore-proxy --output D:\python_scripts\.tmp\proxy-recovery.json' `
  -WindowStyle Hidden -Wait
```

Tenant records, per-tenant settings and finding/session history are in `%LOCALAPPDATA%\SentinelDesk\tenants.sqlite3`. The default organization is seeded once from the legacy `settings.json`, if present. The active tenant's JSON export includes its ID and name. Back up the database with the app closed to preserve history. Raw packets and full command lines are not stored. Persisted findings can include executable paths and network hostnames/addresses. Session counters in exports reflect the current in-memory observation window; database findings and monitoring-session history persist across launches.

These are local organization profiles under one Windows account. They do not provide authenticated server tenancy, remote fleet management, account authorization, encrypted storage or cross-PC synchronization. Tenant selection assigns this PC's observations to an organization. Profiles do not represent isolation from someone who already has access to the same Windows account or database.

For source-only testing with isolated data, use `--data-dir D:\python_scripts\.tmp\test-profile` (or set `SENTINEL_DATA_DIR`). The Windows proxy remains a per-user resource across data directories; proxy ownership is restricted to one Sentinel process at a time.
