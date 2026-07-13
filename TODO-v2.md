# NetGuard — plan de implementación v2

> Continuación del `TODO.md` original. Este documento asume que las Fases 0–7 anteriores ya están implementadas (aunque con los defectos que se ven en las capturas actuales) y define el trabajo siguiente.

## Preguntas de control ya respondidas (para que quede registrado)

1. Orden de prioridad: **(1) bugs visibles → (2) rediseño visual → (3) bloqueo por defecto + aviso de app nueva → (4) conexiones en vivo**.
2. Sí se implementa el modo bloqueo por defecto + notificación aunque implique más trabajo (WFP real, no solo Firewall API).
3. Vistas adicionales confirmadas: **Conexiones en vivo**, **Reglas de sistema/avanzadas**, **Blocklist de apps conocidas**.

Nota sobre el orden real de las fases abajo: "Reglas de sistema" y "Blocklist" no estaban en la lista de 4 prioridades, pero técnicamente son variaciones del mismo mecanismo de filtros WFP que se construye en la Fase C — por eso van inmediatamente después de esa fase en vez de al final. "Conexiones en vivo" sí quedó explícitamente como prioridad 4, así que se mantiene última.

Orden final: **A (bugs) → B (visual) → C (bloqueo por defecto + WFP) → D (reglas de sistema) → E (blocklist) → F (conexiones en vivo)**.

---

## Fase A — Bugs visibles en la captura actual (máxima prioridad)

- [ ] **A.1 Deduplicar filas por ejecutable, no por PID**
  - Causa raíz probable: el coordinador está indexando por PID en vez de por ruta de ejecutable, por eso "Visual Studio Code" y "NVIDIA App" aparecen dos veces.
  - Refactor: `AppMonitorCoordinator` agrupa por `ExecutablePath` como clave primaria. Cada `AppInfo` pasa a tener `HashSet<int> ProcessIds` en vez de un solo `ProcessId`.
  - Cuando llega un evento de `NetworkMonitor` para un PID nuevo: resolver su ruta con `ProcessResolver`; si ya existe un `AppInfo` con esa ruta, agregar el PID al set y sumar los bytes al mismo `AppInfo`; si no, crear uno nuevo.
  - Cuando un PID deja de aparecer en `Process.GetProcesses()` (revisar cada ~5s), quitarlo del set — pero **no borrar la fila**: el `AppInfo` se mantiene con sus totales acumulados aunque no tenga procesos activos en ese momento (así se conserva el consumo total de la sesión, igual que simplewall mantiene las apps en la lista aunque no estén corriendo).
  - Criterio de aceptación explícito: abrir dos ventanas de VS Code (dos procesos, mismo ejecutable) y confirmar que aparece **una sola fila** con el tráfico de ambas sumado.

- [ ] **A.2 Arreglar el `↓ B/s` / `↑ B/s` fijo en 0**
  - No arreglar a ciegas — aislar primero dónde se pierde el dato, en este orden:
    1. `Debug.WriteLine` dentro del callback del `Timer` de `NetworkMonitor`, justo antes de disparar `StatsUpdated`. ¿El delta ya es 0 ahí?
    2. Si ahí hay datos: loguear dentro del handler de `AppMonitorCoordinator` que recibe `StatsUpdated`. ¿Llega el valor correcto?
    3. Si ahí hay datos: revisar el setter de `AppInfo.BytesSentPerSec`/`BytesReceivedPerSec` — ¿dispara `PropertyChanged`? ¿Se está seteando en el hilo de UI (ver A.2.1)?
    4. Revisar el binding XAML de la columna del DataGrid — sospecha número uno: la columna quedó bindeada a `BytesSentTotal` por error de copy-paste en vez de `BytesSentPerSec`.
  - **A.2.1**: si el problema es de threading (el setter se llama desde el hilo ETW y WPF ignora el cambio silenciosamente sin lanzar excepción en algunos casos), confirmar que todo el camino desde `StatsUpdated` hasta el `AppInfo` pasa por el `Dispatcher`/`SynchronizationContext` capturado en la Fase 4.2 del TODO original.
  - Criterio de aceptación: descargar un archivo de varios MB con el navegador y ver que `↓ B/s` sube y baja en tiempo real siguiendo la descarga — no fijo en 0, no fijo en un valor constante.

- [ ] **A.3 Formatear bytes de forma legible**
  - Crear `NetGuard.App/Helpers/ByteSizeFormatter.cs`:
    ```csharp
    public static class ByteSizeFormatter
    {
        public static string Format(long bytes, bool perSecond = false)
        {
            string suffix = perSecond ? "/s" : "";
            if (bytes < 1024) return $"{bytes} B{suffix}";
            if (bytes < 1024 * 1024) return $"{bytes / 1024.0:F1} KB{suffix}";
            if (bytes < 1024L * 1024 * 1024) return $"{bytes / (1024.0 * 1024):F1} MB{suffix}";
            return $"{bytes / (1024.0 * 1024 * 1024):F2} GB{suffix}";
        }
    }
    ```
  - Decisión de dónde aplicarlo: usar un `IValueConverter` (`ByteSizeConverter`) en el XAML del DataGrid, no propiedades `*Display` en `AppInfo` — mantiene el modelo como POCO simple y el formato es un detalle de presentación.
  - Aplicar a las 4 columnas numéricas; en `↓ B/s`/`↑ B/s` pasar `perSecond: true`.

---

## Fase B — Rediseño visual

- [ ] **B.1 Codificación por color según estado**
  - Agregar `enum AppState { Allowed, Blocked, Pending, Protected }` y propiedad `AppState State` a `AppInfo`.
  - 3 `SolidColorBrush` semánticos en `App.xaml`: `AppAllowedBrush` (verde), `AppBlockedBrush` (rojo), `AppProtectedBrush` (gris) — reutilizar los brushes de estado de WPF-UI si ya expone unos (`SystemAccentColor`/paleta de éxito-peligro) en vez de inventar colores nuevos.
  - `Style.Triggers` (o `DataTrigger`) sobre el `DataGridRow` que cambia `Background` según `State`.
  - `Protected` para una lista fija de procesos críticos (`svchost.exe`, `System`, `wininit.exe`, `services.exe`, `lsass.exe`): el `ToggleSwitch` de esas filas queda `IsEnabled="False"` con `ToolTip="Proceso protegido del sistema"`.

- [ ] **B.2 Encabezado de sección con contexto**
  - `TextBlock` sobre el DataGrid: `"Apps con actividad de red ({activas}/{total})"`, donde `activas` = apps con `BytesSentPerSec > 0 || BytesReceivedPerSec > 0` en el último tick, `total` = cantidad de `AppInfo` conocidos en la sesión.

- [ ] **B.3 Barra de estado inferior**
  - `"Filtros: {Activados/Desactivados}"`, `"Apps bloqueadas: {N}"`, `"Apps sin tráfico: {N}"`.

- [ ] **B.4 Ordenamiento de columnas**
  - `CanUserSortColumns="True"`. Para las columnas con `ByteSizeConverter` (B.3 anterior), `SortMemberPath` debe apuntar a la propiedad numérica real (`BytesSentTotal`), no al string formateado — si no, ordena alfabéticamente ("1.2 MB" antes que "980 KB") en vez de por valor real.

- [ ] **B.5 Columna "Agregado" (fecha de primera detección)**
  - `DateTime FirstSeenUtc` en `AppInfo`.
  - Persistir en `%LOCALAPPDATA%\NetGuard\app-registry.json` (diccionario `ExecutablePath → FirstSeenUtc`) para que sobreviva reinicios, escrito por `AppDiscoveryService` la primera vez que ve cada ruta.

---

## Fase C — Modo bloqueo por defecto + notificación de app nueva (WFP real)

> Reemplaza el módulo de bloqueo de la Fase 2 del TODO original (Windows Firewall COM API). Es la fase de mayor riesgo técnico de todo el proyecto — no se puede especificar con el mismo nivel de certeza que las anteriores porque toca APIs de bajo nivel que hay que probar, no solo generar. Presupuestar iteración real acá, no un solo intento.

- [x] **C.0 Investigación obligatoria antes de escribir el módulo final** ✅
  - Plan B ejecutado: **P/Invoke directo a `fwpuclnt.dll`** (los paquetes H.Firewall/H.Wfp no están en la caché local-nuget). Implementado en `NetGuard.ConsoleTest` (`WfpNative.cs` + `Program.cs`).
  - Probado en Windows 11 con sesión dinámica: bloqueo por defecto V4/V6 + excepciones loopback (CONNECT y RECV_ACCEPT) + DNS (puerto 53). **Los 8 filtros se agregan correctamente y el internet se bloquea/restaura como se espera.**
  - Bugs resueltos durante la iteración (dejar registrado para C.1+):
    - Structs: `FWP_VALUE0`/`FWP_CONDITION_VALUE0` son **16 bytes** (la union contiene punteros, no blobs embebidos); `FWPM_FILTER_CONDITION0`=40; `FWPM_FILTER0`=200 (`action` en offset 128). Un tamaño mal daba `0x80320024` FWP_E_INVALID_ACTION_TYPE.
    - Enum `FWP_MATCH_TYPE`: `FLAGS_ALL_SET`=6, `ANY_SET`=7, `NONE_SET`=8, `NOT_EQUAL`=10 (mal daba `0x80320026` FWP_E_MATCH_TYPE_MISMATCH).
    - GUIDs verificados contra `fwpmu.h` oficial: `FWPM_CONDITION_FLAGS`=632ce23b…, `RECV_ACCEPT_V4`=e1cd9fe7…, `RECV_ACCEPT_V6`=a3b42c97…, `IP_PROTOCOL`=3971ef2b… (los mal derivados daban `0x80320002`/`0x80320004`).
  - Los layer/condition GUIDs NO se derivan unos de otros: copiar literales del SDK.

- [ ] **C.1 Filtro base de bloqueo por defecto**
  - Filtro en la capa `FWPM_LAYER_ALE_AUTH_CONNECT_V4`/`V6` que bloquea todo el tráfico saliente por defecto, con `weight` bajo.
  - Los filtros de permiso explícito por app deben tener `weight` más alto — WFP evalúa por peso, no por orden de inserción, así que el orden en que se agregan los filtros no importa, el peso sí.
  - Excepciones siempre permitidas, no configurables en el MVP: localhost (`127.0.0.1`/`::1`), DNS (puerto 53), DHCP.

- [ ] **C.2 Migración desde la Fase 2 original**
  - Al primer arranque de esta versión: leer las reglas existentes con prefijo `NetGuard_Block_` creadas vía `HNetCfg.FwPolicy2`, recrearlas como filtros WFP equivalentes, y **eliminar** las reglas viejas del Firewall de Windows. No dejar dos mecanismos de bloqueo activos en paralelo — es una fuente segura de bugs confusos ("¿por qué esta app sigue bloqueada si la desbloqueé?").

- [ ] **C.3 Detección de apps nuevas vía eventos de red**
  - Antes de escribir P/Invoke propio: revisar si `H.Wfp` (la librería de más bajo nivel de la que depende `H.Firewall`) ya expone algo equivalente a la suscripción de eventos de red de Windows.
  - Si no lo expone: P/Invoke a la función de suscripción de eventos de `fwpuclnt.dll` (estructura de suscripción + callback que recibe el `appId`/ruta del ejecutable responsable de cada conexión bloqueada).
  - Cuando llega un evento de bloqueo para una ruta que **no** está en el registro de decisiones ya tomadas (ni permit ni block explícito), encolarla como "pendiente de decisión".

- [ ] **C.4 Notificación al usuario**
  - **No usar Windows Toast** — evita el registro de AppUserModelID/shortcut de Start Menu que exigen las notificaciones nativas para apps portables sin instalador, lo cual rompe la filosofía de "un solo .exe" del proyecto.
  - Ventanita propia `FluentWindow`, pequeña, `Topmost="True"`, posicionada cerca de la bandeja del sistema: ícono + nombre + ruta + botones "Permitir" / "Bloquear" (+ checkbox "Recordar esta decisión", marcado por defecto).
  - Un popup a la vez; si llegan varias apps nuevas en simultáneo, encolarlas y mostrar la siguiente al cerrar la anterior.
  - Al decidir, crear el filtro WFP correspondiente (permit o block, weight alto) para no volver a preguntar por esa misma ruta.

- [ ] **C.5 Sincronizar la UI existente con el nuevo mecanismo**
  - Reemplazar la fuente de `AppState`/`IsBlocked` en `AppMonitorCoordinator` (hoy consulta las reglas del Firewall de Windows de la Fase 2 vieja) por una consulta equivalente sobre los filtros WFP activos — no mantener dos fuentes de verdad en paralelo.

---

## Fase D — Reglas de sistema / avanzadas

- [ ] **D.1** Nueva pestaña "Reglas de sistema" que lista las excepciones fijas de C.1 (localhost, DNS, DHCP) más reglas para servicios de Windows conocidos (Windows Update, WSL), cada una con su propio filtro WFP dedicado apuntando al servicio en vez de a un exe de usuario.
- [ ] **D.2** Toggle individual por regla, con diálogo de confirmación (no bloqueo de la acción, solo advertencia) si el usuario intenta desactivar una excepción crítica como localhost o DNS.

---

## Fase E — Blocklist de apps conocidas

- [ ] **E.1** Formato: `blocklist.json` embebido, lista de nombres de ejecutable conocidos de telemetría/adware con categoría y fuente. Para el contenido inicial, investigar fuentes públicas de reglas de bloqueo de telemetría de Windows (verificar la licencia de cualquier fuente antes de redistribuir su contenido).
- [ ] **E.2** Configuración con dos modos: "aplicar automáticamente" (crea filtros WFP de bloqueo para cada coincidencia encontrada) vs "modo pasivo" (solo resalta la fila con un ícono de advertencia, sin bloquear).
- [ ] **E.3** Mecanismo de actualización: para el MVP, blocklist local embebida en el build; dejar preparado (no implementar todavía) un punto de extensión para descargar una versión actualizada desde una URL propia más adelante.

---

## Fase F — Vista de conexiones en vivo

- [ ] **F.1** P/Invoke a `GetExtendedTcpTable`/`GetExtendedUdpTable` de `iphlpapi.dll` (estructuras `MIB_TCPTABLE_OWNER_PID`/`MIB_TCPROW_OWNER_PID`) para enumerar conexiones activas con IP/puerto remoto y PID propietario.
- [ ] **F.2** Nueva pestaña "Conexiones": columnas App, IP remota, Puerto, Protocolo, Estado (`ESTABLISHED`, `LISTENING`, etc.).
- [ ] **F.3** Resolución opcional de IP a hostname vía DNS inverso, con timeout corto y caché — no bloquear la UI ni saturar de lookups.
- [ ] **F.4** Refresco cada 2-3 segundos (no en tiempo real estricto como el B/s — es una tabla que se lee bajo demanda, no un stream de eventos).

---

## Regla general para el agente

Mismo criterio que en el TODO original: no saltar de fase sin cerrar el criterio de aceptación anterior. La Fase C en particular no admite "generar todo el módulo de una sola pasada" — cada subtarea (C.0 a C.5) se prueba de forma aislada antes de integrar la siguiente, porque un filtro WFP mal configurado puede dejar la máquina sin acceso a internet hasta reiniciar el servicio BFE (`Base Filtering Engine`), no es un error que se vea con un simple mensaje en consola.
