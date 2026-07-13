# NetGuard

> A simplewall-inspired, per-process network firewall and bandwidth monitor for Windows.

NetGuard monitors real-time network throughput per process using **ETW** (Windows
kernel `NetworkTCPIP` provider) and blocks applications by managing **Windows Firewall**
rules through the Firewall COM API. The UI is built with **WPF + WPF-UI** (Fluent Design)
and ships as a single, portable executable.

## Status

| Phase | Area | State |
|-------|------|-------|
| 0 | Project setup (SDK, csproj, admin manifest, NuGet, WPF-UI, git) | ✅ Done |
| 1 | ETW monitoring module + console validation harness | ✅ Done |
| 2 | Windows Firewall COM blocking module | ✅ Done (code) |
| 3 | Application discovery + icons | ⏳ Planned |
| 4 | Coordinator + UI thread marshaling | ⏳ Planned |
| 5 | WPF-UI interface (DataGrid, ToggleSwitch, search, tray) | ⏳ Planned |
| 6 | Persistence (settings JSON, start with Windows, theme) | ✅ Done |
| 7 | Single-file self-contained packaging | ⏳ Publish done — runtime test pending (7.3) |

See [`TODO.md`](TODO.md) for the full, phase-by-phase implementation plan.

## Requirements

- **Windows 10 / 11**
- **.NET 10 SDK** (the app targets `net10.0-windows`)
- **Administrator privileges** — both the ETW kernel session and the Windows Firewall
  COM API require elevation. The bundled manifest already requests UAC.

## Architecture

| Project | Responsibility |
|---------|----------------|
| `NetGuard.Core` | Monitoring, blocking and discovery logic. No WPF dependencies. |
| `NetGuard.App` | WPF-UI interface, icon conversion, tray icon. |
| `NetGuard.ConsoleTest` | Headless harness used to validate the monitoring/blocking modules. |

## Build & run

```bat
dotnet build NetGuard.slnx
```

Validate the ETW monitor (run the console **as administrator**, then open a browser
and load a page — the browser process should appear with received bytes > 0):

```bat
dotnet run --project NetGuard.ConsoleTest
```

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
