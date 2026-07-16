using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace NetGuard.Core.Blocking;

/// <summary>
/// Suscripción a eventos de red de WFP (FWP_NET_EVENT4) para detectar, en tiempo
/// real, qué aplicaciones tienen tráfico bloqueado por nuestros filtros. Base de
/// la Fase C.3 (detección de apps nuevas). El callback se dispara en un hilo de
/// trabajo de BFE, por eso se reenvía al <see cref="SynchronizationContext"/> del
/// suscriptor (o se usa el <paramref name="onBlockedApp"/> directo si no hay uno).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class NetEventMonitor : IDisposable
{
    private readonly IntPtr _engine;
    private IntPtr _subscription;
    private readonly WfpNative.FwpNetEventCallback4 _callback;
    private readonly SynchronizationContext? _sync;
    private readonly Action<BlockedAppEvent>? _onBlockedApp;
    private readonly Func<string, bool>? _shouldReport;
    private bool _disposed;

    public NetEventMonitor(
        IntPtr engineHandle,
        Action<BlockedAppEvent>? onBlockedApp = null,
        Func<string, bool>? shouldReport = null,
        SynchronizationContext? sync = null)
    {
        _engine = engineHandle;
        _onBlockedApp = onBlockedApp;
        _shouldReport = shouldReport;
        _sync = sync;
        _callback = OnNetEvent;
    }

    /// <summary>
    /// Inicia la suscripción a eventos classify-drop. Lanza <see cref="NetGuardException"/>
    /// si WFP la rechaza (p.ej. sin permisos). Idempotente.
    /// </summary>
    public void Start()
    {
        if (_subscription != IntPtr.Zero)
        {
            return;
        }

        var template = new WfpNative.FWP_NET_EVENT_ENUM_TEMPLATE4
        {
            eventType = WfpNative.FWP_NET_EVENT_TYPE.FWP_NET_EVENT_TYPE_CLASSIFY_DROP,
        };

        var templatePtr = Marshal.AllocHGlobal(Marshal.SizeOf<WfpNative.FWP_NET_EVENT_ENUM_TEMPLATE4>());
        Marshal.StructureToPtr(template, templatePtr, false);

        var subscription = new WfpNative.FWP_NET_EVENT_SUBSCRIPTION0
        {
            enumTemplate = templatePtr,
            flags = WfpNative.FWP_NET_EVENT_FLAG_NONE,
            sessionKey = Guid.Empty,
            providerKey = Guid.Empty,
        };

        uint hr = WfpNative.FwpmNetEventSubscribe4(_engine, in subscription, _callback, IntPtr.Zero, out _subscription);
        Marshal.FreeHGlobal(templatePtr);

        if (hr != 0)
        {
            throw new NetGuardException($"Error de WFP al suscribir net-events: 0x{hr:X8}");
        }
    }

    public void Stop()
    {
        if (_subscription != IntPtr.Zero)
        {
            WfpNative.FwpmNetEventUnsubscribe0(_engine, _subscription);
            _subscription = IntPtr.Zero;
        }
    }

    private void OnNetEvent(IntPtr context, IntPtr eventArrayPtr)
    {
        try
        {
            if (eventArrayPtr == IntPtr.Zero)
            {
                return;
            }

            var array = Marshal.PtrToStructure<WfpNative.FWP_NET_EVENT_ARRAY4>(eventArrayPtr);
            int count = (int)array.numEvents;

            for (int i = 0; i < count; i++)
            {
                IntPtr ev = IntPtr.Add(array.events, i * Marshal.SizeOf<WfpNative.FWP_NET_EVENT4>());
                var netEvent = Marshal.PtrToStructure<WfpNative.FWP_NET_EVENT4>(ev);
                if (netEvent.header.eventType != WfpNative.FWP_NET_EVENT_TYPE.FWP_NET_EVENT_TYPE_CLASSIFY_DROP)
                {
                    continue;
                }

                string? path = AppIdBlobToString(netEvent.header.appId);
                if (string.IsNullOrEmpty(path))
                {
                    continue;
                }

                if (_shouldReport != null && !_shouldReport(path))
                {
                    continue;
                }

                var args = new BlockedAppEvent(path);
                if (_sync != null)
                {
                    _sync.Post(_ => _onBlockedApp?.Invoke(args), null);
                }
                else
                {
                    _onBlockedApp?.Invoke(args);
                }
            }
        }
        catch
        {
            // No propagar excepciones fuera del hilo de BFE.
        }
    }

    /// <summary>
    /// Convierte un FWP_BYTE_BLOB* de appId (formato \device\harddiskvolumeN\...) a una
    /// ruta de archivo legible (p.ej. C:\...\app.exe) usando QueryDosDevice.
    /// </summary>
    private static string? AppIdBlobToString(IntPtr appIdBlobPtr)
    {
        if (appIdBlobPtr == IntPtr.Zero)
        {
            return null;
        }

        var blob = Marshal.PtrToStructure<WfpNative.FWP_BYTE_BLOB>(appIdBlobPtr);
        if (blob.size == 0 || blob.data == IntPtr.Zero)
        {
            return null;
        }

        // El appId WFP es una cadena UNICODE (sin contar el null final).
        int charCount = (int)(blob.size / 2);
        if (charCount <= 0)
        {
            return null;
        }

        string raw = Marshal.PtrToStringUni(blob.data, charCount);
        if (string.IsNullOrEmpty(raw))
        {
            return null;
        }

        return DevicePathToDosPath(raw);
    }

    private static string DevicePathToDosPath(string devicePath)
    {
        // \device\harddiskvolumeN\...\app.exe  ->  N:\...\app.exe
        const string prefix = @"\device\harddiskvolume";
        if (!devicePath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return devicePath;
        }

        int slash = devicePath.IndexOf('\\', prefix.Length);
        string volume = slash >= 0 ? devicePath.Substring(0, slash) : devicePath;
        string rest = slash >= 0 ? devicePath.Substring(slash) : string.Empty;

        for (char drive = 'A'; drive <= 'Z'; drive++)
        {
            string dosDevice = @"\\.\" + drive + ':';
            var sb = new System.Text.StringBuilder(260);
            uint len = QueryDosDevice(dosDevice, sb, (uint)sb.Capacity);
            if (len == 0)
            {
                continue;
            }

            string mapped = sb.ToString();
            if (mapped.Equals(volume, StringComparison.OrdinalIgnoreCase))
            {
                return drive + ":" + rest;
            }
        }

        return devicePath;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDevice(string lpDeviceName, System.Text.StringBuilder lpTargetPath, uint ucchMax);

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;
        Stop();
    }
}

/// <summary>Datos de una app cuya conexión fue bloqueada por WFP.</summary>
public sealed class BlockedAppEvent
{
    public string ExecutablePath { get; }
    public DateTime TimestampUtc { get; }

    public BlockedAppEvent(string executablePath)
    {
        ExecutablePath = executablePath;
        TimestampUtc = DateTime.UtcNow;
    }
}
