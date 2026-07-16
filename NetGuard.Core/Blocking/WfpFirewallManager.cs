using System;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Threading;

namespace NetGuard.Core.Blocking;

/// <summary>
/// Implementación de <see cref="IFirewallManager"/> sobre la Windows Filtering
/// Platform (WFP), vía P/Invoke a fwpuclnt.dll (<see cref="WfpNative"/>).
///
/// Modelo actual (Fase C.1): <b>blocklist</b> — bloqueo por aplicación con
/// filtros persistentes (appId + BLOCK en las capas ALE_AUTH_CONNECT V4/V6).
/// Los filtros sobreviven al cierre del proceso y a reinicios.
///
/// Andamiaje de <b>bloqueo por defecto</b> (block-all + excepciones fijas)
/// implementado en <see cref="EnableDefaultBlock"/>/<see cref="DisableDefaultBlock"/>
/// pero <b>no activado</b> — reservado para cuando exista la notificación (C.4).
///
/// Requiere privilegios de administrador (garantizados por el manifest de la app).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WfpFirewallManager : IFirewallManager, IDisposable
{
    // GUIDs propios de NetGuard (fijos: identifican nuestros objetos en BFE).
    public static readonly Guid ProviderKey = new("a7b3c9d1-2e4f-4a6b-8c1d-3f5e7a9b0c2d");
    public static readonly Guid SubLayerKey = new("b8c4d0e2-3f50-4b7c-9d2e-4a6f8b0c1d3e");

    // Clave reservada en el store para los filtros del modo bloqueo por defecto.
    private const string DefaultBlockKey = "__netguard_default_block__";

    // Pesos: WFP evalúa por peso (mayor gana). block-all mínimo, excepciones máximo.
    private const byte WeightBlockAll = 1;
    private const byte WeightPerApp = 10;
    private const byte WeightException = 15;

    private readonly FirewallStore _store;
    private readonly bool _persistent;
    private readonly object _lock = new();
    private IntPtr _engine;
    private IntPtr _providerKeyPtr;
    private bool _disposed;

    // Watchdog (Item 2): auto-desbloquea el bloqueo por defecto tras un timeout
    // si nadie lo renueva. Solo en modo no-persistente (pruebas).
    private Timer? _watchdogTimer;

    public WfpFirewallManager() : this(persistent: true)
    {
    }

    public WfpFirewallManager(bool persistent = true, FirewallStore? store = null)
    {
        _persistent = persistent;
        _store = store ?? new FirewallStore();
        OpenEngine();
        EnsureProviderAndSubLayer();

        // Item 3: cubrir salidas "normales" (Ctrl+C, excepción no manejada).
        // Un Process.Kill externo lo cubre el Item 1 (sesión dinámica), no esto.
        if (!_persistent)
        {
            AppDomain.CurrentDomain.ProcessExit += OnProcessExit;
            Console.CancelKeyPress += OnCancelKeyPress;
        }
    }

    private void OnProcessExit(object? sender, EventArgs e)
    {
        if (IsDefaultBlockEnabled())
        {
            DisableDefaultBlock();
        }
    }

    private void OnCancelKeyPress(object? sender, ConsoleCancelEventArgs e)
    {
        if (IsDefaultBlockEnabled())
        {
            DisableDefaultBlock();
        }
    }

    // ===================== IFirewallManager =====================

    public void BlockApplication(string executablePath)
    {
        if (!File.Exists(executablePath))
        {
            throw new ArgumentException($"El archivo no existe: {executablePath}", nameof(executablePath));
        }

        lock (_lock)
        {
            if (_store.TryGet(executablePath, out var existing) &&
                existing.Decision == FirewallDecision.Block &&
                existing.FilterIds.Count > 0)
            {
                return; // Ya bloqueado.
            }

            var ids = AddAppRules(executablePath, WfpNative.FWP_ACTION_BLOCK, WeightPerApp);
            _store.Set(executablePath, FirewallDecision.Block, ids);
        }
    }

    public void UnblockApplication(string executablePath)
    {
        lock (_lock)
        {
            if (_store.TryGet(executablePath, out var existing))
            {
                DeleteFilters(existing.FilterIds);
                _store.Remove(executablePath);
            }
        }
    }

    public bool IsBlocked(string executablePath) => _store.GetBlocked().Contains(executablePath);

    public IReadOnlySet<string> GetAllBlockedExecutables() => _store.GetBlocked();

    // ===================== Bloqueo por defecto (no activado en C.1) =====================

    /// <summary>
    /// Activa el modo bloqueo por defecto: block-all (saliente V4/V6) + excepciones
    /// fijas (loopback, DNS, DHCP). Idempotente.
    /// </summary>
    public void EnableDefaultBlock()
    {
        lock (_lock)
        {
            if (_store.TryGet(DefaultBlockKey, out var existing) && existing.FilterIds.Count > 0)
            {
                return; // Ya activo.
            }

            var ids = new List<ulong>();
            BeginTransaction();
            try
            {
                // 1) Bloqueo por defecto (weight mínimo).
                ids.Add(AddFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, WfpNative.FWP_ACTION_BLOCK, WeightBlockAll, null, "NetGuard Block-All V4"));
                ids.Add(AddFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, WfpNative.FWP_ACTION_BLOCK, WeightBlockAll, null, "NetGuard Block-All V6"));

                // 2) Excepción loopback (localhost) en CONNECT y RECV_ACCEPT.
                var loopback = new[] { LoopbackCondition() };
                ids.Add(AddFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, WfpNative.FWP_ACTION_PERMIT, WeightException, loopback, "NetGuard Loopback V4 Out"));
                ids.Add(AddFilter(WfpNative.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, WfpNative.FWP_ACTION_PERMIT, WeightException, loopback, "NetGuard Loopback V4 In"));
                ids.Add(AddFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, WfpNative.FWP_ACTION_PERMIT, WeightException, loopback, "NetGuard Loopback V6 Out"));
                ids.Add(AddFilter(WfpNative.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, WfpNative.FWP_ACTION_PERMIT, WeightException, loopback, "NetGuard Loopback V6 In"));

                // 3) Excepción DNS (puerto remoto 53) V4/V6.
                var dns = new[] { RemotePortCondition(53) };
                ids.Add(AddFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, WfpNative.FWP_ACTION_PERMIT, WeightException, dns, "NetGuard DNS V4"));
                ids.Add(AddFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, WfpNative.FWP_ACTION_PERMIT, WeightException, dns, "NetGuard DNS V6"));

                // 4) Excepción DHCP (UDP, puerto remoto 67) V4.
                var dhcp = new[] { ProtocolCondition(WfpNative.IPPROTO_UDP), RemotePortCondition(67) };
                ids.Add(AddFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, WfpNative.FWP_ACTION_PERMIT, WeightException, dhcp, "NetGuard DHCP V4"));

                CommitTransaction();
            }
            catch
            {
                AbortTransaction();
                throw;
            }

            _store.Set(DefaultBlockKey, FirewallDecision.Block, ids);
        }

        // Watchdog (Item 2): solo en modo no-persistente (pruebas). En producción
        // el bloqueo debe sobrevivir al proceso, así que no se auto-desactiva.
        StartWatchdog();
    }

    /// <summary>
    /// (Item 2) Arma/reinicia el watchdog que auto-desactiva el bloqueo por defecto
    /// tras <see cref="DefaultBlockTimeoutMs"/> si nadie lo renueva. Solo en pruebas.
    /// </summary>
    private void StartWatchdog()
    {
        if (_persistent)
        {
            return;
        }

        const int DefaultBlockTimeoutMs = 90_000;
        _watchdogTimer?.Dispose();
        _watchdogTimer = new Timer(_ =>
        {
            Console.WriteLine("[NetGuard] Watchdog: timeout de bloqueo por defecto alcanzado, auto-desbloqueando.");
            DisableDefaultBlock();
        }, null, DefaultBlockTimeoutMs, Timeout.Infinite);
    }

    /// <summary>
    /// (Item 2) Extiende el plazo del watchdog por <paramref name="extra"/>. Útil cuando
    /// una prueba manual sabe que tardará más que el timeout por defecto (90s).
    /// </summary>
    public void ExtendDefaultBlockTimeout(TimeSpan extra)
    {
        if (_persistent || _watchdogTimer is null)
        {
            return;
        }

        _watchdogTimer.Change((long)extra.TotalMilliseconds, Timeout.Infinite);
    }

    /// <summary>Desactiva el modo bloqueo por defecto (quita block-all + excepciones).</summary>
    public void DisableDefaultBlock()
    {
        lock (_lock)
        {
            _watchdogTimer?.Dispose();
            _watchdogTimer = null;

            if (_store.TryGet(DefaultBlockKey, out var existing))
            {
                DeleteFilters(existing.FilterIds);
                _store.Remove(DefaultBlockKey);
            }
        }
    }

    public bool IsDefaultBlockEnabled()
    {
        return _store.TryGet(DefaultBlockKey, out var e) && e.FilterIds.Count > 0;
    }

    /// <summary>Expone el engine handle para pruebas/hosting que necesiten suscribir net-events.</summary>
    public IntPtr TestGetEngine() => _engine;

    // ===================== Infraestructura WFP =====================

    private void OpenEngine()
    {
        IntPtr namePtr = Marshal.StringToHGlobalUni("NetGuard");
        IntPtr descPtr = Marshal.StringToHGlobalUni("NetGuard WFP session");
        try
        {
            var session = new WfpNative.FWPM_SESSION0
            {
                // Sesión dinámica en modo prueba: BFE borra todo al morir el proceso,
                // imposibilitando dejar filtros huérfanos (causa raíz del incidente).
                flags = _persistent ? 0 : WfpNative.FWPM_SESSION_FLAG_DYNAMIC,
                txnWaitTimeoutInMSec = 0,
                displayData = new WfpNative.FWPM_DISPLAY_DATA0 { name = namePtr, description = descPtr },
            };

            uint hr = WfpNative.FwpmEngineOpen0(null, WfpNative.RPC_C_AUTHN_WINNT, IntPtr.Zero, in session, out _engine);
            Check(hr, "abrir el motor WFP");
        }
        finally
        {
            Marshal.FreeHGlobal(namePtr);
            Marshal.FreeHGlobal(descPtr);
        }
    }

    private void EnsureProviderAndSubLayer()
    {
        // Puntero al GUID del provider, reutilizado por todos los filtros.
        _providerKeyPtr = Marshal.AllocHGlobal(Marshal.SizeOf<Guid>());
        Marshal.StructureToPtr(ProviderKey, _providerKeyPtr, false);

        // Provider persistente solo en modo producción.
        IntPtr provName = Marshal.StringToHGlobalUni("NetGuard");
        IntPtr provDesc = Marshal.StringToHGlobalUni("NetGuard firewall provider");
        try
        {
            var provider = new WfpNative.FWPM_PROVIDER0
            {
                providerKey = ProviderKey,
                displayData = new WfpNative.FWPM_DISPLAY_DATA0 { name = provName, description = provDesc },
                flags = _persistent ? WfpNative.FWPM_PROVIDER_FLAG_PERSISTENT : 0,
            };
            uint hr = WfpNative.FwpmProviderAdd0(_engine, in provider, IntPtr.Zero);
            CheckAllowExisting(hr, "agregar el provider WFP");
        }
        finally
        {
            Marshal.FreeHGlobal(provName);
            Marshal.FreeHGlobal(provDesc);
        }

        // Sublayer persistente.
        IntPtr slName = Marshal.StringToHGlobalUni("NetGuard SubLayer");
        IntPtr slDesc = Marshal.StringToHGlobalUni("NetGuard filters");
        try
        {
            var subLayer = new WfpNative.FWPM_SUBLAYER0
            {
                subLayerKey = SubLayerKey,
                displayData = new WfpNative.FWPM_DISPLAY_DATA0 { name = slName, description = slDesc },
                flags = _persistent ? WfpNative.FWPM_SUBLAYER_FLAG_PERSISTENT : 0,
                providerKey = _providerKeyPtr,
                weight = 0xFFFF,
            };
            uint hr = WfpNative.FwpmSubLayerAdd0(_engine, in subLayer, IntPtr.Zero);
            CheckAllowExisting(hr, "agregar el sublayer WFP");
        }
        finally
        {
            Marshal.FreeHGlobal(slName);
            Marshal.FreeHGlobal(slDesc);
        }
    }

    /// <summary>Crea filtros appId (V4 + V6, salientes) para una app. Devuelve sus ids.</summary>
    private List<ulong> AddAppRules(string executablePath, uint action, byte weight)
    {
        uint hr = WfpNative.FwpmGetAppIdFromFileName0(executablePath, out IntPtr appId);
        Check(hr, $"obtener el appId de '{executablePath}'");

        var ids = new List<ulong>();
        BeginTransaction();
        try
        {
            var conditions = new[] { AppIdCondition(appId) };
            var name = "NetGuard " + Path.GetFileName(executablePath);
            ids.Add(AddFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, action, weight, conditions, name + " V4"));
            ids.Add(AddFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, action, weight, conditions, name + " V6"));
            CommitTransaction();
        }
        catch
        {
            AbortTransaction();
            throw;
        }
        finally
        {
            WfpNative.FwpmFreeMemory0(ref appId);
        }

        return ids;
    }

    private ulong AddFilter(Guid layer, uint action, byte weight, WfpNative.FWPM_FILTER_CONDITION0[]? conditions, string name)
    {
        IntPtr namePtr = Marshal.StringToHGlobalUni(name);
        GCHandle condHandle = default;
        try
        {
            var filter = new WfpNative.FWPM_FILTER0
            {
                filterKey = Guid.NewGuid(),
                displayData = new WfpNative.FWPM_DISPLAY_DATA0 { name = namePtr, description = namePtr },
                flags = _persistent ? WfpNative.FWPM_FILTER_FLAG_PERSISTENT : 0,
                providerKey = _providerKeyPtr,
                layerKey = layer,
                subLayerKey = SubLayerKey,
                weight = new WfpNative.FWP_VALUE0 { type = WfpNative.FWP_UINT8, uint8 = weight },
                action = new WfpNative.FWPM_ACTION0 { type = action },
                numFilterConditions = (uint)(conditions?.Length ?? 0),
            };

            if (conditions is { Length: > 0 })
            {
                condHandle = GCHandle.Alloc(conditions, GCHandleType.Pinned);
                filter.filterCondition = condHandle.AddrOfPinnedObject();
            }

            uint hr = WfpNative.FwpmFilterAdd0(_engine, in filter, IntPtr.Zero, out ulong id);
            Check(hr, $"agregar el filtro '{name}'");
            return id;
        }
        finally
        {
            if (condHandle.IsAllocated)
            {
                condHandle.Free();
            }
            Marshal.FreeHGlobal(namePtr);
        }
    }

    private void DeleteFilters(IEnumerable<ulong> ids)
    {
        foreach (var id in ids)
        {
            uint hr = WfpNative.FwpmFilterDeleteById0(_engine, id);
            // Ignorar "no encontrado": el filtro pudo haberse eliminado ya.
            if (hr != 0 && hr != WfpNative.FWP_E_FILTER_NOT_FOUND)
            {
                throw new NetGuardException($"Error al eliminar el filtro WFP {id} (0x{hr:X8})");
            }
        }
    }

    // ===================== Condiciones =====================

    private static WfpNative.FWPM_FILTER_CONDITION0 AppIdCondition(IntPtr appIdBlobPtr) => new()
    {
        fieldKey = WfpNative.FWPM_CONDITION_ALE_APP_ID,
        matchType = WfpNative.FWP_MATCH_EQUAL,
        conditionValue = new WfpNative.FWP_CONDITION_VALUE0
        {
            type = WfpNative.FWP_BYTE_BLOB_TYPE,
            byteBlob = appIdBlobPtr,
        },
    };

    private static WfpNative.FWPM_FILTER_CONDITION0 LoopbackCondition() => new()
    {
        fieldKey = WfpNative.FWPM_CONDITION_FLAGS,
        matchType = WfpNative.FWP_MATCH_FLAGS_ALL_SET,
        conditionValue = new WfpNative.FWP_CONDITION_VALUE0
        {
            type = WfpNative.FWP_UINT32,
            uint32 = WfpNative.FWP_CONDITION_FLAG_IS_LOOPBACK,
        },
    };

    private static WfpNative.FWPM_FILTER_CONDITION0 RemotePortCondition(ushort port) => new()
    {
        fieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_PORT,
        matchType = WfpNative.FWP_MATCH_EQUAL,
        conditionValue = new WfpNative.FWP_CONDITION_VALUE0
        {
            type = WfpNative.FWP_UINT16,
            uint16 = port,
        },
    };

    private static WfpNative.FWPM_FILTER_CONDITION0 ProtocolCondition(byte protocol) => new()
    {
        fieldKey = WfpNative.FWPM_CONDITION_IP_PROTOCOL,
        matchType = WfpNative.FWP_MATCH_EQUAL,
        conditionValue = new WfpNative.FWP_CONDITION_VALUE0
        {
            type = WfpNative.FWP_UINT8,
            uint8 = protocol,
        },
    };

    // ===================== Transacciones y errores =====================

    private void BeginTransaction() => Check(WfpNative.FwpmTransactionBegin0(_engine, 0), "iniciar la transacción WFP");

    private void CommitTransaction() => Check(WfpNative.FwpmTransactionCommit0(_engine), "confirmar la transacción WFP");

    private void AbortTransaction() => WfpNative.FwpmTransactionAbort0(_engine);

    private static void Check(uint hr, string operation)
    {
        if (hr != 0)
        {
            throw new NetGuardException($"Error de WFP al {operation}: 0x{hr:X8}");
        }
    }

    private static void CheckAllowExisting(uint hr, string operation)
    {
        if (hr != 0 && hr != WfpNative.FWP_E_ALREADY_EXISTS)
        {
            throw new NetGuardException($"Error de WFP al {operation}: 0x{hr:X8}");
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;

        if (!_persistent)
        {
            AppDomain.CurrentDomain.ProcessExit -= OnProcessExit;
            Console.CancelKeyPress -= OnCancelKeyPress;
        }

        _watchdogTimer?.Dispose();
        _watchdogTimer = null;

        if (_engine != IntPtr.Zero)
        {
            WfpNative.FwpmEngineClose0(_engine);
            _engine = IntPtr.Zero;
        }

        if (_providerKeyPtr != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(_providerKeyPtr);
            _providerKeyPtr = IntPtr.Zero;
        }
    }
}
