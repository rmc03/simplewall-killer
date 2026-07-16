# NetGuard

> A simplewall-inspired, per-process network firewall and bandwidth monitor for Windows.

NetGuard monitors real-time network throughput per process using **ETW** (Windows
kernel `NetworkTCPIP` provider) and blocks applications at the kernel level using the
**Windows Filtering Platform (WFP)** via direct P/Invoke to `fwpuclnt.dll`. The UI is
built with **WPF + WPF-UI** (Fluent Design) and ships as a single, portable executable.

> **Blocking engine:** the original design used the Windows Firewall COM API
> (`HNetCfg.FwPolicy2`). That module was fully replaced by a native **WFP** engine in
> Fase C — see [`TODO-v2.md`](TODO-v2.md) and the migration notes below. The old COM
> `FirewallRuleManager` only survives as a one-time migration source (COM → WFP).

## Status

| Phase | Area | State |
|-------|------|-------|
| 0 | Project setup (SDK, csproj, admin manifest, NuGet, WPF-UI, git) | ✅ Done |
| 1 | ETW monitoring module + console validation harness | ✅ Done |
| 2 | Windows Firewall COM blocking module | ✅ Done (superseded — see Fase C) |
| 3 | Application discovery + icons | ⏳ Planned |
| 4 | Coordinator + UI thread marshaling | ⏳ Planned |
| 5 | WPF-UI interface (DataGrid, ToggleSwitch, search, tray) | ⏳ Planned |
| 6 | Persistence (settings JSON, start with Windows, theme) | ✅ Done |
| 7 | Single-file self-contained packaging | ✅ Publish done — runtime test pending (7.3) |
| C.0 | WFP research — direct P/Invoke to `fwpuclnt.dll` | ✅ Done |
| C.1 | WFP base blocking filter (per-app blocklist) | ✅ Done |
| C.2 | COM → WFP one-time migration | ✅ Done |
| C.5 | Coordinator wired to `IFirewallManager` (WFP) | ✅ Done |

See [`TODO.md`](TODO.md) (Fases 0–7) and [`TODO-v2.md`](TODO-v2.md) (Fases A–F, WFP
engine) for the full, phase-by-phase implementation plan. The incident-hardening work
is tracked in [`TODO-emergencia.md`](TODO-emergencia.md).

## Requirements

- **Windows 10 / 11**
- **.NET 10 SDK** (the app targets `net10.0-windows`)
- **Administrator privileges** — the ETW kernel session, the WFP engine and the
  Base Filtering Engine (BFE) all require elevation. The bundled manifest already
  requests UAC.

## Architecture

| Project | Responsibility |
|---------|----------------|
| `NetGuard.Core` | Monitoring, blocking and discovery logic. No WPF dependencies. |
| `NetGuard.App` | WPF-UI interface, icon conversion, tray icon. |
| `NetGuard.ConsoleTest` | Headless harness used to validate the monitoring/blocking modules. |

### Blocking engine (WFP)

- `NetGuard.Core/Blocking/WfpFirewallManager.cs` — the `IFirewallManager`
  implementation. Opens the BFE engine, registers its own provider + sublayer, and
  adds/removes kernel filters (`ALE_AUTH_CONNECT_V4/V6`, loopback + DNS + DHCP
  exceptions). Supports a **dynamic session** mode (filters auto-released if the
  process dies) used by the test harness, and a **persistent** mode for production.
- `NetGuard.Core/Blocking/WfpNative.cs` — P/Invoke declarations for `fwpuclnt.dll`
  (`FwpmEngineOpen0`, `FwpmFilterAdd0`, etc.) plus the matching native structs and
  the WFP layer/condition GUIDs.
- `NetGuard.Core/Blocking/FirewallMigration.cs` — one-time COM → WFP migration.
- `NetGuard.Core/Blocking/NetEventMonitor.cs` — subscribes to WFP network events
  (basis for the "new app" notification in Fase C.3/C.4).

## Build & run

```bat
dotnet build NetGuard.slnx
```

Validate the ETW monitor (run the console **as administrator**, then open a browser
and load a page — the browser process should appear with received bytes > 0):

```bat
dotnet run --project NetGuard.ConsoleTest
```

> ⚠️ Any test that calls `EnableDefaultBlock()` / `events` / `manager` with real
> blocking must run inside **Windows Sandbox** (see `TODO-emergencia.md` — a crashed
> persistent default-block previously cut the host's internet). The console harness
> uses a dynamic WFP session so a crash there auto-releases the filters.

## Dependencies / offline restore

The committed `NuGet.Config` points only to a **local offline feed** (`local-nuget/`)
used during development on a restricted network. That folder is git-ignored.

- **Normal machine with internet:** restore from the public NuGet feed:

  ```bat
  dotnet restore NetGuard.slnx --source https://api.nuget.org/v3/index.json
  ```

- **Fully offline / restricted network:** populate the local feed with the helper
  script (run on any machine with internet, then copy the `local-nuget/` folder back):

  ```bat
  powershell -ExecutionPolicy Bypass -File download-packages.ps1
  ```

The three root packages are: `WPF-UI` 4.3.0, `Microsoft.Diagnostics.Tracing.TraceEvent`
and `Microsoft.CSharp`.

## License

[MIT](LICENSE) © 2026 Ruslan Martinez.
