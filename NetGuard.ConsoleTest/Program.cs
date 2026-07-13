using System;
using System.Runtime.InteropServices;
using System.Threading;
using NetGuard.ConsoleTest;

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
            using var fw = new NetGuard.Core.Blocking.WfpFirewallManager();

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

    static void Countdown(int seconds)
    {
        for (int i = seconds; i > 0; i--)
        {
            Console.Write($"\rTiempo restante: {i}s   ");
            Thread.Sleep(1000);
        }
        Console.WriteLine();
    }

    static int Main(string[] args)
    {
        if (args.Length > 0 && string.Equals(args[0], "manager", StringComparison.OrdinalIgnoreCase))
        {
            return ManagerTest(args);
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
            if (result != 0)
            {
                Console.WriteLine($"Error al agregar subcapa: 0x{result:X8}");
                return 1;
            }
            Console.WriteLine("Subcapa WFP agregada.");

            int fallos = 0;
            uint r;

            // 1) Bloqueo por defecto (todo el trafico saliente V4/V6).
            if ((r = AddFilter(engineHandle, subLayerGuid, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                WfpNative.FWP_ACTION_BLOCK, WEIGHT_BLOCK_ALL, null, "BlockAllV4")) != 0) { Console.WriteLine($"FALLO BlockAllV4: 0x{r:X8}"); fallos++; }
            if ((r = AddFilter(engineHandle, subLayerGuid, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                WfpNative.FWP_ACTION_BLOCK, WEIGHT_BLOCK_ALL, null, "BlockAllV6")) != 0) { Console.WriteLine($"FALLO BlockAllV6: 0x{r:X8}"); fallos++; }

            // 2) Excepcion loopback (localhost) V4/V6, CONNECT y RECV_ACCEPT.
            var loopback = new[]
            {
                new WfpNative.FWPM_FILTER_CONDITION0
                {
                    fieldKey = WfpNative.FWPM_CONDITION_FLAGS,
                    matchType = WfpNative.FWP_MATCH_FLAGS_ALL_SET,
                    conditionValue = new WfpNative.FWP_CONDITION_VALUE0
                    {
                        type = WfpNative.FWP_UINT32,
                        uint32 = WfpNative.FWP_CONDITION_FLAG_IS_LOOPBACK,
                    }
                }
            };
            if ((r = AddFilter(engineHandle, subLayerGuid, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                WfpNative.FWP_ACTION_PERMIT, WEIGHT_EXCEPTIONS, loopback, "LoopbackV4-Out")) != 0) { Console.WriteLine($"FALLO LoopbackV4-Out: 0x{r:X8}"); fallos++; }
            if ((r = AddFilter(engineHandle, subLayerGuid, WfpNative.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                WfpNative.FWP_ACTION_PERMIT, WEIGHT_EXCEPTIONS, loopback, "LoopbackV4-In")) != 0) { Console.WriteLine($"FALLO LoopbackV4-In: 0x{r:X8}"); fallos++; }
            if ((r = AddFilter(engineHandle, subLayerGuid, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                WfpNative.FWP_ACTION_PERMIT, WEIGHT_EXCEPTIONS, loopback, "LoopbackV6-Out")) != 0) { Console.WriteLine($"FALLO LoopbackV6-Out: 0x{r:X8}"); fallos++; }
            if ((r = AddFilter(engineHandle, subLayerGuid, WfpNative.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                WfpNative.FWP_ACTION_PERMIT, WEIGHT_EXCEPTIONS, loopback, "LoopbackV6-In")) != 0) { Console.WriteLine($"FALLO LoopbackV6-In: 0x{r:X8}"); fallos++; }

            // 3) Excepcion DNS (puerto 53) V4/V6.
            var dns = new[]
            {
                new WfpNative.FWPM_FILTER_CONDITION0
                {
                    fieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType = WfpNative.FWP_MATCH_EQUAL,
                    conditionValue = new WfpNative.FWP_CONDITION_VALUE0
                    {
                        type = WfpNative.FWP_UINT16,
                        uint16 = 53,
                    }
                }
            };
            if ((r = AddFilter(engineHandle, subLayerGuid, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                WfpNative.FWP_ACTION_PERMIT, WEIGHT_EXCEPTIONS, dns, "DnsV4")) != 0) { Console.WriteLine($"FALLO DnsV4: 0x{r:X8}"); fallos++; }
            if ((r = AddFilter(engineHandle, subLayerGuid, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                WfpNative.FWP_ACTION_PERMIT, WEIGHT_EXCEPTIONS, dns, "DnsV6")) != 0) { Console.WriteLine($"FALLO DnsV6: 0x{r:X8}"); fallos++; }

            if (fallos > 0)
            {
                Console.WriteLine($"\nSe agregaron filtros con {fallos} error(es). Revisa los HRESULT arriba.");
            }
            else
            {
                Console.WriteLine("\nTodos los filtros agregados correctamente.");
            }

            Console.WriteLine("\n[!] INTERNET DEBERIA ESTAR BLOQUEADO (excepto DNS y localhost) [!]");
            Console.WriteLine("Prueba: abrir navegador (debe fallar), 'ping 127.0.0.1' (OK), resolver DNS (OK).");
            for (int i = 15; i > 0; i--)
            {
                Console.Write($"\rTiempo restante: {i}s   ");
                Thread.Sleep(1000);
            }
            Console.WriteLine("\n\nLevantando el bloqueo...");
        }
        catch (Exception ex)
        {
            Console.WriteLine("Excepcion:");
            Console.WriteLine(ex.ToString());
        }
        finally
        {
            if (engineHandle != IntPtr.Zero)
            {
                WfpNative.FwpmEngineClose0(engineHandle);
                Console.WriteLine("Motor WFP cerrado. Sesion dinamica destruida (Internet restaurado).");
            }
        }

        Console.WriteLine("Prueba completada. Presiona cualquier tecla para salir.");
        Console.ReadKey();
        return 0;
    }
}
