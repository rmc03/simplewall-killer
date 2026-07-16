using System;
using System.Runtime.InteropServices;
using System.Threading;
using NetGuard.Core.Blocking;

internal class Program
{
    // Pesos (byte). WFP ordena por peso: el mas bajo pierde.
    // block-all debe ser el mas bajo; las excepciones las mas altas.
    private const byte WEIGHT_BLOCK_ALL = 1;
    private const byte WEIGHT_EXCEPTIONS = 15;

    static WfpNative.FWPM_DISPLAY_DATA0 MakeDisplay(string name, string desc, out IntPtr n, out IntPtr d)
    {
        n = Marshal.StringToHGlobalUni(name);
        d = Marshal.StringToHGlobalUni(desc);
        return new WfpNative.FWPM_DISPLAY_DATA0 { name = n, description = d };
    }

    static uint AddFilter(
        IntPtr engine,
        Guid subLayer,
        Guid layer,
        uint action,
        byte weight,
        WfpNative.FWPM_FILTER_CONDITION0[]? conditions,
        string name)
    {
        IntPtr n = IntPtr.Zero, d = IntPtr.Zero;
        var display = MakeDisplay(name, name, out n, out d);
        var filter = new WfpNative.FWPM_FILTER0
        {
            filterKey = Guid.NewGuid(),
            displayData = display,
            subLayerKey = subLayer,
            layerKey = layer,
            weight = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, uint8 = weight },
            numFilterConditions = (uint)(conditions?.Length ?? 0),
            action = new WfpNative.FWPM_ACTION0 { type = action },
        };

        uint result;
        if (conditions != null && conditions.Length > 0)
        {
            var handle = GCHandle.Alloc(conditions, GCHandleType.Pinned);
            try
            {
                filter.filterCondition = handle.AddrOfPinnedObject();
                result = WfpNative.FwpmFilterAdd0(engine, in filter, IntPtr.Zero, out _);
            }
            finally
            {
                handle.Free();
            }
        }
        else
        {
            filter.filterCondition = IntPtr.Zero;
            result = WfpNative.FwpmFilterAdd0(engine, in filter, IntPtr.Zero, out _);
        }

        Marshal.FreeHGlobal(n);
        Marshal.FreeHGlobal(d);
        return result;
    }

    static void SelfTest()
    {
        Console.WriteLine("Self-test de structs (sin admin)...");
        CheckSize<WfpNative.FWP_VALUE0>("FWP_VALUE0", 16);
        CheckSize<WfpNative.FWP_CONDITION_VALUE0>("FWP_CONDITION_VALUE0", 16);
        CheckSize<WfpNative.FWPM_ACTION0>("FWPM_ACTION0", 20);
        CheckSize<WfpNative.FWPM_FILTER_CONDITION0>("FWPM_FILTER_CONDITION0", 40);
        CheckSize<WfpNative.FWPM_FILTER0>("FWPM_FILTER0", 200);
        Console.WriteLine($"  offset action  = {Marshal.OffsetOf<WfpNative.FWPM_FILTER0>(nameof(WfpNative.FWPM_FILTER0.action))} (esperado 128)");
        Try("FWP_VALUE0", () => { var x = new WfpNative.FWP_VALUE0(); x.type = 1; x.uint8 = 5; });
        Try("FWP_CONDITION_VALUE0", () => { var x = new WfpNative.FWP_CONDITION_VALUE0(); x.type = 2; x.uint16 = 53; });
        Try("FWPM_ACTION0", () => { var x = new WfpNative.FWPM_ACTION0(); x.type = WfpNative.FWP_ACTION_BLOCK; });
        Try("FWPM_FILTER_CONDITION0", () => { var x = new WfpNative.FWPM_FILTER_CONDITION0(); x.matchType = WfpNative.FWP_MATCH_EQUAL; });
        Try("FWPM_FILTER0", () => { var x = new WfpNative.FWPM_FILTER0(); x.flags = 0; });
        Try("FWPM_SUBLAYER0", () => { var x = new WfpNative.FWPM_SUBLAYER0(); x.weight = 0xFFFF; });
        Try("FWPM_SESSION0", () => { var x = new WfpNative.FWPM_SESSION0(); x.displayData = new WfpNative.FWPM_DISPLAY_DATA0 { name = IntPtr.Zero, description = IntPtr.Zero }; });
        var guids = new System.Reflection.FieldInfo[]
        {
            typeof(WfpNative).GetField(nameof(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4))!,
            typeof(WfpNative).GetField(nameof(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6))!,
            typeof(WfpNative).GetField(nameof(WfpNative.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4))!,
            typeof(WfpNative).GetField(nameof(WfpNative.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6))!,
            typeof(WfpNative).GetField(nameof(WfpNative.FWPM_CONDITION_IP_REMOTE_PORT))!,
            typeof(WfpNative).GetField(nameof(WfpNative.FWPM_CONDITION_IP_PROTOCOL))!,
            typeof(WfpNative).GetField(nameof(WfpNative.FWPM_CONDITION_FLAGS))!,
            typeof(WfpNative).GetField(nameof(WfpNative.FWPM_CONDITION_ALE_APP_ID))!,
        };
        foreach (var f in guids)
            Try($"Guid {f.Name}", () => { var g = (Guid)f.GetValue(null)!; _ = g.ToString(); });
        Console.WriteLine("Self-test terminado.\n");
    }

    static void CheckSize<T>(string name, int expected)
    {
        int actual = Marshal.SizeOf<T>();
        string mark = actual == expected ? "OK " : "FALLO";
        Console.WriteLine($"  {mark} sizeof({name}) = {actual} (esperado {expected})");
    }

    static void Try(string name, Action a)
    {
        try { a(); Console.WriteLine($"  OK  {name}"); }
        catch (Exception ex) { Console.WriteLine($"  FALLO {name}: {ex.GetType().Name}: {ex.Message}"); }
    }

    static bool IsAdmin()
    {
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        var principal = new System.Security.Principal.WindowsPrincipal(identity);
        return principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
    }

    // Prueba de la implementacion real de Core: NetGuard.Core.Blocking.WfpFirewallManager.
    // Uso: NetGuard.ConsoleTest.exe manager [rutaExe]
    static int ManagerTest(string[] args)
    {
        Console.WriteLine("NetGuard WfpFirewallManager Test (Fase C.1)");
        Console.WriteLine("-------------------------------------------");

        if (!IsAdmin())
        {
            Console.WriteLine("ERROR FATAL: Ejecutar como Administrador.");
            return 1;
        }

        string target = args.Length > 1 ? args[1] : @"C:\Windows\System32\curl.exe";
        if (!System.IO.File.Exists(target))
        {
            Console.WriteLine($"No existe el ejecutable objetivo: {target}");
            Console.WriteLine("Pasa una ruta valida: NetGuard.ConsoleTest.exe manager \"C:\\ruta\\app.exe\"");
            Console.ReadKey();
            return 1;
        }

        try
        {
            // En modo prueba usamos sesión DINAMICA (persistent: false): si el proceso
            // muere a mitad de un countdown, BFE limpia todos los filtros solo. Ver
            // TODO-emergencia.md (Item 1). Idealmente correr dentro de Windows Sandbox.
            using var fw = new NetGuard.Core.Blocking.WfpFirewallManager(persistent: false);

            Console.WriteLine($"Bloqueando: {target}");
            fw.BlockApplication(target);
            Console.WriteLine($"  IsBlocked = {fw.IsBlocked(target)}");
            Console.WriteLine($"  Bloqueadas: {string.Join(", ", fw.GetAllBlockedExecutables())}");

            Console.WriteLine($"\n[!] '{System.IO.Path.GetFileName(target)}' NO deberia tener internet [!]");
            Console.WriteLine($"Prueba en otra consola: \"{target}\" https://example.com  (debe fallar/timeout)");
            Countdown(30);

            Console.WriteLine("\nDesbloqueando...");
            fw.UnblockApplication(target);
            Console.WriteLine($"  IsBlocked = {fw.IsBlocked(target)}");

            Console.WriteLine("\n--- Prueba de bloqueo por defecto (EnableDefaultBlock) ---");
            Console.WriteLine("Activando block-all + excepciones (loopback/DNS/DHCP)...");
            fw.EnableDefaultBlock();
            Console.WriteLine($"  IsDefaultBlockEnabled = {fw.IsDefaultBlockEnabled()}");
            Console.WriteLine("[!] INTERNET DEBERIA ESTAR BLOQUEADO (excepto DNS/localhost) [!]");
            Countdown(30);

            Console.WriteLine("\nDesactivando bloqueo por defecto...");
            fw.DisableDefaultBlock();
            Console.WriteLine($"  IsDefaultBlockEnabled = {fw.IsDefaultBlockEnabled()}");

            Console.WriteLine("\nPrueba de manager completada.");
            return 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine("\n=== EXCEPCION ===");
            Console.WriteLine(ex.ToString());
            return 1;
        }
        finally
        {
            Console.WriteLine("\nPresiona una tecla para salir.");
            Console.ReadKey();
        }
    }

    // Prueba aislada de C.3: suscripcion a net-events de WFP.
    // Activa block-all, suscribe los drops y reporta las apps detectadas.
    // Uso: NetGuard.ConsoleTest.exe events
    static int EventsTest(string[] args)
    {
        Console.WriteLine("NetGuard NetEventMonitor Test (Fase C.3)");
        Console.WriteLine("----------------------------------------");

        if (!IsAdmin())
        {
            Console.WriteLine("ERROR FATAL: Ejecutar como Administrador.");
            Console.ReadKey();
            return 1;
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            // Sesión DINAMICA (persistent: false): si se mata el proceso a mitad del
            // countdown, BFE borra los filtros huérfanos solo. Preferiblemente dentro
            // de Windows Sandbox para aislar la pila de red de la máquina real.
            using var fw = new NetGuard.Core.Blocking.WfpFirewallManager(persistent: false);

            Console.WriteLine("Activando bloqueo por defecto (block-all)...");
            fw.EnableDefaultBlock();

            Console.WriteLine("Suscribiendo net-events de bloqueo...");
            var monitor = new NetGuard.Core.Blocking.NetEventMonitor(
                fw.TestGetEngine(),
                onBlockedApp: e =>
                {
                    if (seen.Add(e.ExecutablePath))
                    {
                        Console.WriteLine($"  [BLOQUEADA] {e.ExecutablePath}");
                    }
                });
            monitor.Start();

            Console.WriteLine("\n[!] INTERNET BLOQUEADO. Abri navegador / curl / apps para verlas aqui.");
            Console.WriteLine("[!] El popup real (C.4) aun no existe; esto solo detecta y lista.\n");
            Countdown(30);

            monitor.Stop();
            fw.DisableDefaultBlock();
            Console.WriteLine($"\nTotal de apps distintas detectadas: {seen.Count}");
            return 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine("\n=== EXCEPCION ===");
            Console.WriteLine(ex.ToString());
            return 1;
        }
        finally
        {
            Console.WriteLine("\nPresiona una tecla para salir.");
            Console.ReadKey();
        }
    }

    // Boton de panico: borra SOLO los objetos WFP de NetGuard (provider/sublayer/filtros)
    // por su GUID, restaurando internet sin tocar el Firewall de Windows ni otras reglas.
    // Uso: NetGuard.ConsoleTest.exe cleanup [--hard]
    //   --hard: si el borrado por GUID falla, reinicia el servicio Base Filtering Engine (BFE).
    static int CleanupTest(string[] args)
    {
        Console.WriteLine("NetGuard WFP Cleanup (boton de panico)");
        Console.WriteLine("--------------------------------------");

        if (!IsAdmin())
        {
            Console.WriteLine("ERROR FATAL: Ejecutar como Administrador.");
            Console.ReadKey();
            return 1;
        }

        bool hard = args.Length > 1 && string.Equals(args[1], "--hard", StringComparison.OrdinalIgnoreCase);

        IntPtr engine = IntPtr.Zero;
        try
        {
            engine = OpenEnginePlain();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"No se pudo abrir el motor WFP: {ex.Message}");
            if (hard)
            {
                return RestartBfe();
            }
            Console.ReadKey();
            return 1;
        }

        try
        {
            Console.WriteLine($"Provider : {NetGuard.Core.Blocking.WfpFirewallManager.ProviderKey}");
            Console.WriteLine($"SubLayer : {NetGuard.Core.Blocking.WfpFirewallManager.SubLayerKey}");
            Console.WriteLine();

            // Las modificaciones de objetos WFP requieren una transaccion.
            WfpNative.FwpmTransactionBegin0(engine, 0);

            // 1) Filtros del provider (los que cuelgan de nuestro sublayer/provider).
            Console.Write("Eliminando filtros de NetGuard... ");
            int removed = DeleteFiltersByProvider(engine);
            Console.WriteLine($"{removed} eliminados.");

            // 2) Sublayer.
            Console.Write("Eliminando sublayer... ");
            uint hr = WfpNative.FwpmSubLayerDeleteByKey0(engine, in NetGuard.Core.Blocking.WfpFirewallManager.SubLayerKey);
            Console.WriteLine(hr == 0 || hr == WfpNative.FWP_E_NOT_FOUND ? "OK" : $"HR 0x{hr:X8}");

            // 3) Provider.
            Console.Write("Eliminando provider... ");
            hr = WfpNative.FwpmProviderDeleteByKey0(engine, in NetGuard.Core.Blocking.WfpFirewallManager.ProviderKey);
            Console.WriteLine(hr == 0 || hr == WfpNative.FWP_E_NOT_FOUND ? "OK" : $"HR 0x{hr:X8}");

            WfpNative.FwpmTransactionCommit0(engine);
            Console.WriteLine("\nLimpieza completada. Internet deberia estar restaurado.");
            return 0;
        }
        catch (Exception ex)
        {
            try { WfpNative.FwpmTransactionAbort0(engine); } catch { }
            Console.WriteLine($"\n=== EXCEPCION ===\n{ex}");
            if (hard)
            {
                return RestartBfe();
            }
            return 1;
        }
        finally
        {
            if (engine != IntPtr.Zero)
            {
                WfpNative.FwpmEngineClose0(engine);
            }
            Console.WriteLine("\nPresiona una tecla para salir.");
            Console.ReadKey();
        }
    }

    static IntPtr OpenEnginePlain()
    {
        IntPtr n = Marshal.StringToHGlobalUni("NetGuard Cleanup");
        IntPtr d = Marshal.StringToHGlobalUni("NetGuard cleanup session");
        try
        {
            var session = new WfpNative.FWPM_SESSION0
            {
                flags = 0,
                txnWaitTimeoutInMSec = 0,
                displayData = new WfpNative.FWPM_DISPLAY_DATA0 { name = n, description = d },
            };
            uint hr = WfpNative.FwpmEngineOpen0(null, WfpNative.RPC_C_AUTHN_WINNT, IntPtr.Zero, in session, out IntPtr engine);
            if (hr != 0)
            {
                throw new Exception($"FwpmEngineOpen0 0x{hr:X8}");
            }
            return engine;
        }
        finally
        {
            Marshal.FreeHGlobal(n);
            Marshal.FreeHGlobal(d);
        }
    }

    // === FIX APLICADO AQUI ===
    // Bug original: FwpmFilterEnum0 devuelve un FWPM_FILTER0** (array de PUNTEROS a
    // cada filtro), no un array contiguo de structs FWPM_FILTER0. El codigo anterior
    // saltaba de a "sizeof(FWPM_FILTER0)" bytes directamente sobre ese buffer de
    // punteros, leyendo bytes de punteros como si fueran campos del struct (y para
    // i grande, leyendo directamente fuera del buffer). Por eso f.subLayerKey nunca
    // coincidia con el GUID real y siempre reportaba 0 filtros eliminados.
    static int DeleteFiltersByProvider(IntPtr engine)
    {
        Guid netGuardSubLayer = NetGuard.Core.Blocking.WfpFirewallManager.SubLayerKey;

        // Plantilla NULL = enumerar todos los filtros; filtramos por sublayer en codigo manejado.
        uint hr = WfpNative.FwpmFilterCreateEnumHandle0(engine, IntPtr.Zero, out IntPtr enumHandle);
        if (hr != 0)
        {
            // Sin filtros para enumerar: nada que borrar.
            return 0;
        }

        int removed = 0;
        try
        {
            while (true)
            {
                hr = WfpNative.FwpmFilterEnum0(engine, enumHandle, 100, out IntPtr entries, out uint num);
                if (hr != 0 || num == 0)
                {
                    break;
                }

                // entries es un array de punteros (FWPM_FILTER0*), no un array contiguo
                // de structs. Primero copiamos los punteros, despues dereferenciamos cada uno.
                IntPtr[] pointers = new IntPtr[num];
                Marshal.Copy(entries, pointers, 0, (int)num);

                for (int i = 0; i < (int)num; i++)
                {
                    var f = Marshal.PtrToStructure<WfpNative.FWPM_FILTER0>(pointers[i]);
                    if (f.subLayerKey != netGuardSubLayer)
                    {
                        continue;
                    }

                    Guid key = f.filterKey;
                    uint dhr = WfpNative.FwpmFilterDeleteByKey0(engine, in key);
                    if (dhr == 0)
                    {
                        removed++;
                    }
                }

                WfpNative.FwpmFreeMemory0(ref entries);
            }
        }
        finally
        {
            WfpNative.FwpmFilterDestroyEnumHandle0(engine, enumHandle);
        }

        return removed;
    }

    static int RestartBfe()
    {
        Console.WriteLine("\n[--hard] Reiniciando el servicio Base Filtering Engine (BFE)...");
        try
        {
            using var proc = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = "net",
                Arguments = "stop BFE",
                UseShellExecute = false,
                CreateNoWindow = true,
            });
            proc?.WaitForExit();
            using var proc2 = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = "net",
                Arguments = "start BFE",
                UseShellExecute = false,
                CreateNoWindow = true,
            });
            proc2?.WaitForExit();
            Console.WriteLine("BFE reiniciado. Filtros dinamicos limpiados.");
            return 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"No se pudo reiniciar BFE: {ex.Message}");
            return 1;
        }
    }

    // Item 5: countdown cancelable. Si se pulsa cualquier tecla, se corta al toque
    // en vez de esperar el timeout completo (util para abortar una prueba manual).
    static void Countdown(int seconds)
    {
        for (int i = seconds; i > 0; i--)
        {
            Console.Write($"\rTiempo restante: {i}s (pulsa una tecla para salir)   ");
            for (int j = 0; j < 10; j++)
            {
                if (Console.KeyAvailable)
                {
                    Console.ReadKey(true);
                    Console.WriteLine("\rCountdown cancelado por el usuario.                       ");
                    return;
                }
                Thread.Sleep(100);
            }
        }
        Console.WriteLine();
    }

    static int Main(string[] args)
    {
        if (args.Length > 0 && string.Equals(args[0], "manager", StringComparison.OrdinalIgnoreCase))
        {
            return ManagerTest(args);
        }

        if (args.Length > 0 && string.Equals(args[0], "events", StringComparison.OrdinalIgnoreCase))
        {
            return EventsTest(args);
        }

        if (args.Length > 0 && string.Equals(args[0], "cleanup", StringComparison.OrdinalIgnoreCase))
        {
            return CleanupTest(args);
        }

        SelfTest();

        Console.WriteLine("NetGuard WFP Test (Fase C.0)");
        Console.WriteLine("-----------------------------");

        using (var identity = System.Security.Principal.WindowsIdentity.GetCurrent())
        {
            var principal = new System.Security.Principal.WindowsPrincipal(identity);
            if (!principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator))
            {
                Console.WriteLine("ERROR FATAL: Ejecutar como Administrador.");
                return 1;
            }
        }

        IntPtr engineHandle = IntPtr.Zero;
        Guid subLayerGuid = Guid.Empty;
        try
        {
            IntPtr sN = Marshal.StringToHGlobalUni("NetGuard Dynamic Session");
            IntPtr sD = Marshal.StringToHGlobalUni("Test session for Phase C.0");
            var session = new WfpNative.FWPM_SESSION0
            {
                flags = WfpNative.FWPM_SESSION_FLAG_DYNAMIC,
                txnWaitTimeoutInMSec = WfpNative.INFINITE,
                displayData = new WfpNative.FWPM_DISPLAY_DATA0
                {
                    name = sN,
                    description = sD,
                }
            };

            uint result = WfpNative.FwpmEngineOpen0(null, WfpNative.RPC_C_AUTHN_WINNT, IntPtr.Zero, in session, out engineHandle);
            Marshal.FreeHGlobal(sN);
            Marshal.FreeHGlobal(sD);
            if (result != 0)
            {
                Console.WriteLine($"Error al abrir motor WFP: 0x{result:X8}");
                return 1;
            }
            Console.WriteLine("Motor WFP abierto (sesion DINAMICA).");

            subLayerGuid = Guid.NewGuid();
            IntPtr slN = Marshal.StringToHGlobalUni("NetGuard Test SubLayer");
            IntPtr slD = Marshal.StringToHGlobalUni("Subcapa de prueba");
            var subLayer = new WfpNative.FWPM_SUBLAYER0
            {
                subLayerKey = subLayerGuid,
                displayData = new WfpNative.FWPM_DISPLAY_DATA0 { name = slN, description = slD },
                weight = 0xFFFF,
            };
            result = WfpNative.FwpmSubLayerAdd0(engineHandle, in subLayer, IntPtr.Zero);
            Marshal.FreeHGlobal(slN);
            Marshal.FreeHGlobal(slD);

            // === A PARTIR DE ACA: reconstruido por mi, no por vos ===
            // Tu mensaje se cortó exactamente en el "if (result != 0)" siguiente a esto.
            // Esta sesion es DINAMICA (FWPM_SESSION_FLAG_DYNAMIC), asi que cualquier
            // filtro/sublayer que hubiera agregado esta rama se limpia solo al cerrar
            // el engine, sin importar cuantos pasos mas tuviera originalmente. Por eso
            // cierro esto de forma minima y segura en vez de inventar mas pasos:
            // no afecta a manager/events/cleanup, que ya retornaron antes de llegar aca.
            if (result != 0)
            {
                Console.WriteLine($"Error al agregar sublayer de prueba: 0x{result:X8}");
                return 1;
            }
            Console.WriteLine("Sublayer de prueba agregado correctamente.");
            Console.WriteLine("\nAuto-test de Fase C.0 completado.");
            return 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine("\n=== EXCEPCION ===");
            Console.WriteLine(ex.ToString());
            return 1;
        }
        finally
        {
            if (engineHandle != IntPtr.Zero)
            {
                WfpNative.FwpmEngineClose0(engineHandle);
            }
        }
    }
}
