# NetGuard — plan de implementación

> Nombre de trabajo: `NetGuard` (renombrable en cualquier momento, solo son strings/namespaces).
> Este documento está pensado para que un agente de código (Cline, OpenCode, Antigravity, etc.) lo ejecute **fase por fase, en orden estricto**, sin saltar a la siguiente hasta cerrar el criterio de aceptación de la anterior. Las Fases 1 y 2 son las de mayor riesgo técnico (APIs de bajo nivel de Windows) y deben validarse por consola, sin UI de por medio.

## Decisiones de arquitectura (no cambiar sin aprobación explícita)

- Lenguaje/runtime: **C# / .NET 10** (`net10.0-windows`), LTS actual soportado hasta nov. 2028.
- UI: **WPF + WPF-UI 4.3.0** (paquete NuGet `WPF-UI`, Fluent Design, distribución portable en un solo `.exe`).
- Bloqueo de conexiones (MVP): **Windows Firewall COM API** (`HNetCfg.FwPolicy2` / `HNetCfg.FWRule`), no WFP crudo. WFP queda como posible mejora futura, no para el MVP.
- Monitoreo de consumo: **ETW**, proveedor de kernel `NetworkTCPIP`, consumido con el paquete `Microsoft.Diagnostics.Tracing.TraceEvent`.
- La app **requiere privilegios de administrador** siempre (WFP/Firewall API y la sesión ETW de kernel lo exigen).
- Estructura de 2 proyectos:
  - `NetGuard.Core` (class library, sin UI, sin dependencias de WPF): lógica de bloqueo, monitoreo y descubrimiento de apps.
  - `NetGuard.App` (WPF): interfaz, binding, conversión de íconos a `BitmapSource`.

---

## Fase 0 — Setup del proyecto

- [ ] **0.1 Crear solución y proyectos**
  ```
  dotnet new sln -n NetGuard
  dotnet new classlib -n NetGuard.Core -f net10.0-windows
  dotnet new wpf -n NetGuard.App -f net10.0-windows
  dotnet sln add NetGuard.Core/NetGuard.Core.csproj NetGuard.App/NetGuard.App.csproj
  dotnet add NetGuard.App/NetGuard.App.csproj reference NetGuard.Core/NetGuard.Core.csproj
  ```
  Criterio de aceptación: `dotnet build` desde la raíz compila ambos proyectos sin error.

- [ ] **0.2 Configurar `.csproj`**
  - En **ambos** proyectos: `<TargetFramework>net10.0-windows</TargetFramework>`, `<Platforms>x64</Platforms>`, `<Nullable>enable</Nullable>`.
  - En `NetGuard.App.csproj`: `<RuntimeIdentifier>win-x64</RuntimeIdentifier>`, `<UseWPF>true</UseWPF>`, `<UseWindowsForms>true</UseWindowsForms>` (necesario para `NotifyIcon` de la bandeja del sistema en la Fase 5).
  - Importante: `NetGuard.Core` **no** debe tener `<UseWPF>true</UseWPF>` ni referenciar `PresentationCore`/`PresentationFramework` — debe quedar libre de tipos de WPF (ver 3.3).

- [ ] **0.3 Manifiesto de elevación de administrador**
  - Crear `NetGuard.App/app.manifest` con `requestedExecutionLevel level="requireAdministrator" uiAccess="false"`.
  - En `NetGuard.App.csproj`: `<ApplicationManifest>app.manifest</ApplicationManifest>`.
  - Criterio de aceptación: al ejecutar el `.exe` compilado, Windows muestra el prompt de UAC antes de abrir cualquier ventana.

- [ ] **0.4 Instalar paquetes NuGet**
  ```
  dotnet add NetGuard.App package WPF-UI --version 4.3.0
  dotnet add NetGuard.Core package Microsoft.Diagnostics.Tracing.TraceEvent
  dotnet add NetGuard.Core package Microsoft.CSharp
  ```
  El paquete `Microsoft.CSharp` es obligatorio en `NetGuard.Core` porque la Fase 2 usa `dynamic` para invocar COM — sin esta referencia el build falla con `CS0656`.

- [ ] **0.5 Configurar WPF-UI**
  - En `App.xaml`, agregar `xmlns:ui="http://schemas.lepo.co/wpfui/2022/xaml"` y en `Application.Resources`: `<ui:ThemesDictionary Theme="Dark" />` + `<ui:ControlsDictionary />`.
  - Cambiar `MainWindow` de `Window` a `ui:FluentWindow` en `MainWindow.xaml`, y en el constructor de `MainWindow.xaml.cs` llamar a `ApplicationThemeManager.Apply(this);` después de `InitializeComponent();`.
  - Criterio de aceptación: la app arranca con barra de título moderna estilo Windows 11 (Mica/Fluent), no la ventana WPF clásica gris.

- [ ] **0.6 Git**
  - `git init`, `.gitignore` estándar de .NET (`bin/`, `obj/`, `.vs/`).

---

## Fase 1 — Módulo de monitoreo ETW (implementar primero: es la parte diferencial frente a simplewall)

Objetivo de la fase: una consola de prueba que imprima en tiempo real bytes enviados/recibidos por proceso. **No tocar la UI hasta que esto funcione.**

- [ ] **1.1** Crear `NetGuard.Core/Monitoring/ProcessNetworkStats.cs`:
  ```csharp
  public sealed class ProcessNetworkStats
  {
      public int ProcessId { get; init; }
      public long BytesSentTotal { get; set; }
      public long BytesReceivedTotal { get; set; }
      public long BytesSentDelta { get; set; }     // desde el último tick, para calcular velocidad
      public long BytesReceivedDelta { get; set; }
  }
  ```

- [ ] **1.2** Crear `NetGuard.Core/Monitoring/NetworkMonitor.cs` (`IDisposable`):
  - Nombre de sesión fijo, ej. `"NetGuard-ETW-Session"`. **Antes** de crear la sesión, verificar `TraceEventSession.GetActiveSessionNames()`; si ya existe una sesión con ese nombre (quedó huérfana de una corrida anterior que crasheó), detenerla con `new TraceEventSession("NetGuard-ETW-Session") { StopOnDispose = true }.Stop()` antes de crear la nueva.
  - Chequeo temprano: si `!TraceEventSession.IsElevated()`, lanzar excepción propia `NetGuardException("Se requieren privilegios de administrador para monitorear la red")` sin intentar nada más.
  - `session.EnableKernelProvider(KernelTraceEventParser.Keywords.NetworkTCPIP);`
  - Suscribirse en `session.Source.Kernel` a: `TcpIpSend`, `TcpIpSendIPV6`, `TcpIpRecv`, `TcpIpRecvIPV6`, `UdpIpSend`, `UdpIpSendIPV6`, `UdpIpRecv`, `UdpIpRecvIPV6`. Cada evento expone `.ProcessID` y `.size` (bytes de la operación).
    - ⚠️ Verificar la casing/nombre exacto de `.size` contra el IntelliSense de la versión instalada de `TraceEvent` antes de compilar en serio — es el punto donde una versión distinta del paquete podría diferir.
  - Los handlers de `Send*` suman a `BytesSentTotal`/`BytesSentDelta`, los de `Recv*` a `BytesReceivedTotal`/`BytesReceivedDelta`, sobre un `ConcurrentDictionary<int, ProcessNetworkStats>`.
  - `session.Source.Process()` es bloqueante → correr en `Task.Run(() => session.Source.Process(), TaskCreationOptions.LongRunning)`.
  - `System.Threading.Timer` interno cada 1000 ms: toma snapshot del diccionario, dispara `event EventHandler<IReadOnlyDictionary<int, ProcessNetworkStats>>? StatsUpdated`, y resetea los campos `*Delta` a 0 (los `*Total` no se resetean).
  - `Dispose()`: detener el timer, `session.Stop()`, `session.Dispose()`.

- [ ] **1.3** Crear `NetGuard.Core/Monitoring/ProcessResolver.cs`:
  - `static string? GetExecutablePath(int pid)` envolviendo `Process.GetProcessById(pid).MainModule?.FileName` en `try/catch` de `Win32Exception`, `InvalidOperationException` y `ArgumentException` (proceso ya terminado o sin permisos) → devolver `null` en cualquiera de esos casos, nunca dejar que la excepción suba.
  - Cachear en `Dictionary<int, string>`, purgar entradas cuyo PID ya no esté en `Process.GetProcesses()` cada ~30s.

- [ ] **1.4 Harness de prueba en consola** (paso obligatorio antes de la Fase 2):
  - Crear proyecto temporal: `dotnet new console -n NetGuard.ConsoleTest -f net10.0-windows`, referenciar `NetGuard.Core`.
  - Instanciar `NetworkMonitor`, suscribirse a `StatsUpdated`, imprimir por proceso: `"{nombre} (PID {pid}): ↓{BytesReceivedDelta} B/s ↑{BytesSentDelta} B/s"`.
  - **Criterio de aceptación explícito**: ejecutar como administrador, abrir un navegador y cargar una página. El proceso del navegador debe aparecer en consola con `BytesReceivedDelta > 0` dentro de los primeros 2 segundos. Si no aparece nada, el problema casi siempre es falta de privilegios de admin o una sesión ETW duplicada de una corrida anterior — resolver eso antes de seguir.

---

## Fase 2 — Módulo de bloqueo (Windows Firewall COM API)

- [ ] **2.1 Interop COM sin type library** (evita depender de "Add COM Reference" de Visual Studio, que un agente de VS Code no puede hacer):
  - CLSID de `HNetCfg.FwPolicy2`: `E2B3C97F-6AE1-41AC-817A-F6F92166D7DD`
  - CLSID de `HNetCfg.FWRule`: `2C5BC43E-3369-4C33-AB0C-BE9469677AF4`
  - ⚠️ Antes de usarlos, verificar que existen en el registro: `HKEY_CLASSES_ROOT\CLSID\{E2B3C97F-6AE1-41AC-817A-F6F92166D7DD}` debe apuntar a `hnetcfg.dll`. Si el agente tiene dudas, que confirme esto con `reg query` antes de escribir el resto del módulo — un CLSID incorrecto falla en tiempo de ejecución, no en compilación.
  - Patrón de instanciación: `dynamic policy = Activator.CreateInstance(Type.GetTypeFromCLSID(new Guid("E2B3C97F-6AE1-41AC-817A-F6F92166D7DD")))!;`
  - Prueba mínima: `Console.WriteLine(policy.CurrentProfileTypes);` no debe lanzar excepción.

- [ ] **2.2** Crear `NetGuard.Core/Blocking/FirewallRuleManager.cs`:
  - `private const string RulePrefix = "NetGuard_Block_";` — **todas** las reglas creadas por la app usan este prefijo, para nunca tocar reglas del usuario que no sean nuestras.
  - `public void BlockApplication(string executablePath)`:
    - Validar `File.Exists(executablePath)` antes de nada; si no existe, `throw new ArgumentException(...)`.
    - Nombre de regla: `RulePrefix + Path.GetFileNameWithoutExtension(executablePath)`. Si ya existe una regla con ese nombre, solo asegurar `Enabled = true` en vez de duplicar.
    - Crear `dynamic rule` desde el CLSID de `FWRule`, configurar:
      - `rule.Name = ruleName;`
      - `rule.ApplicationName = executablePath;`
      - `rule.Direction = 2;` (`NET_FW_RULE_DIR_OUT`)
      - `rule.Action = 0;` (`NET_FW_ACTION_BLOCK`)
      - `rule.Enabled = true;`
      - `rule.Profiles = 2147483647;` (`NET_FW_PROFILE2_ALL`)
    - `policy.Rules.Add(rule);`
  - `public void UnblockApplication(string executablePath)`: buscar la regla por nombre y `policy.Rules.Remove(ruleName);`.
  - `public bool IsBlocked(string executablePath)`: `foreach (dynamic rule in policy.Rules)` (el runtime de C# soporta `foreach` directo sobre colecciones COM vía `_NewEnum`, no hace falta código adicional) comparando `rule.Name` y `rule.Enabled`.
  - `public IReadOnlySet<string> GetAllBlockedExecutables()`: recorre todas las reglas con `Name` que empiece con `RulePrefix` y devuelve sus `ApplicationName` — se usa para sincronizar el estado al iniciar la app (Fase 4).
  - Envolver todas las llamadas COM en `try/catch (COMException ex)` → relanzar `NetGuardException` con mensaje descriptivo, nunca dejar pasar una `COMException` cruda a la UI.

- [ ] **2.3 Prueba manual obligatoria** (antes de tocar la UI):
  - Desde el harness de consola: `firewallManager.BlockApplication(@"C:\Windows\System32\curl.exe");`
  - En `cmd`: `curl https://example.com` → debe fallar por timeout o conexión rechazada.
  - `firewallManager.UnblockApplication(...)`, repetir el `curl` → debe funcionar.
  - Criterio de aceptación: ambos comportamientos confirmados manualmente.

---

## Fase 3 — Descubrimiento de aplicaciones

- [ ] **3.1** Crear `NetGuard.Core/Discovery/AppInfo.cs` implementando `INotifyPropertyChanged` desde el inicio (se bindea directo en la UI en la Fase 5, evita refactor después): `ProcessId`, `ExecutablePath`, `DisplayName`, `IsBlocked`, `BytesSentTotal`, `BytesReceivedTotal`, `BytesSentPerSec`, `BytesReceivedPerSec`.

- [ ] **3.2** Crear `NetGuard.Core/Discovery/AppDiscoveryService.cs`: combina los PID vistos por `NetworkMonitor` con `Process.GetProcesses()` para resolver nombre. Filtrar silenciosamente (sin excepción) procesos sin `MainModule` accesible (PID 0, procesos del sistema, procesos sin permisos).

- [ ] **3.3 Íconos — mantener fuera de `NetGuard.Core`**:
  - En `NetGuard.Core/Discovery/IconExtractor.cs`: `static System.Drawing.Icon? GetIcon(string executablePath)` usando `Icon.ExtractAssociatedIcon(executablePath)`. Este método **devuelve `System.Drawing.Icon`, no `BitmapSource`** — `Core` no debe saber que existe WPF.
  - En `NetGuard.App/Helpers/IconConverter.cs`: `static BitmapSource ToBitmapSource(this System.Drawing.Icon icon)` usando `Imaging.CreateBitmapSourceFromHIcon(icon.Handle, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions())`, llamando `icon.Dispose()` después de crear el `BitmapSource`.
  - Cachear por ruta de ejecutable en `ConcurrentDictionary<string, BitmapSource>` — la extracción es costosa, no repetirla en cada tick de refresco.

---

## Fase 4 — Integración (coordinador central)

- [ ] **4.1** Crear `NetGuard.Core/AppMonitorCoordinator.cs`: se suscribe a `NetworkMonitor.StatsUpdated`, resuelve cada PID nuevo vía `AppDiscoveryService`, actualiza `BytesSent/Received` y marca `IsBlocked` consultando `FirewallRuleManager.GetAllBlockedExecutables()` (llamar una sola vez al iniciar, cachear el `HashSet`, no golpear el firewall en cada tick). Expone `event EventHandler? AppsUpdated`.

- [ ] **4.2 Marshaling a hilo de UI (punto crítico, error común)**:
  - `StatsUpdated` se dispara desde el hilo de background de ETW, **nunca** desde el hilo de UI.
  - Capturar el `SynchronizationContext` de la UI al construir el `MainViewModel` y usar `context.Post(...)` (o `Dispatcher.Invoke`) para toda actualización de propiedades bindeadas.
  - Criterio de aceptación: la app corre sin lanzar `InvalidOperationException` de "el objeto de subproceso llamador no puede tener acceso a este objeto".

---

## Fase 5 — Interfaz (WPF-UI)

- [ ] **5.1** `MainWindow.xaml`: una sola pantalla para el MVP (sin `NavigationView` todavía, no sobre-diseñar antes de validar el core). `DataGrid` estilizado con columnas: ícono, nombre, `↓ B/s`, `↑ B/s`, total de sesión, `ui:ToggleSwitch` para bloquear/desbloquear.
- [ ] **5.2** `ItemsSource` bindeado a `ObservableCollection<AppInfo>` expuesta por un `MainViewModel` que envuelve al `AppMonitorCoordinator`.
- [ ] **5.3** Evento `Toggled` del `ui:ToggleSwitch` llama a `coordinator.ToggleBlock(appInfo)`.
- [ ] **5.4** Barra de búsqueda (`ui:TextBox`) filtrando vía `CollectionViewSource.Filter`.
- [ ] **5.5** Bandeja del sistema con `System.Windows.Forms.NotifyIcon` (habilitado por `UseWindowsForms` en 0.2), menú contextual "Mostrar" / "Salir".

---

## Fase 6 — Persistencia

- [x] **6.1** `SettingsService` guardando en `%LOCALAPPDATA%\NetGuard\settings.json` (tamaño/posición de ventana, tema) con `System.Text.Json`.
- [x] **6.2** (opcional, no bloqueante) "Iniciar con Windows" vía `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (UI de toggle + selector de tema añadidos en `MainWindow`).

---

## Fase 7 — Empaquetado

- [x] **7.1**
  ```
  dotnet publish NetGuard.App -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true
  ```
  (los runtime packs 10.0.9 se añadieron a `local-nuget/` para permitir publish 100% offline).
- [x] **7.2** `<ApplicationIcon>app.ico</ApplicationIcon>` en `NetGuard.App.csproj` (icono placeholder generado offline).
- [ ] **7.3** Probar el `.exe` publicado en una máquina sin SDK de .NET instalado (gracias a `--self-contained`), confirmando que sigue pidiendo UAC y arranca bien.

---

## Regla general para el agente

No avanzar de fase sin haber cerrado el criterio de aceptación explícito de la anterior. Las Fases 1 y 2 tocan APIs de Windows con poca tolerancia a error silencioso (ETW y COM fallan de formas que no siempre lanzan excepción clara) — validarlas por consola es lo que evita perder tiempo debuggeando la UI cuando el problema está más abajo.
