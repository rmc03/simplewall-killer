using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace NetGuard.Core.Blocking;

/// <summary>
/// P/Invoke mínimo a fwpuclnt.dll (Windows Filtering Platform).
///
/// Los layouts de structs se tomaron del SDK de Windows (fwpmtypes.h/fwptypes.h)
/// y se verificaron en runtime. Los tamaños son críticos:
///   FWP_VALUE0             = 16 bytes (la union contiene PUNTEROS, no blobs embebidos)
///   FWP_CONDITION_VALUE0   = 16 bytes
///   FWPM_ACTION0           = 20 bytes
///   FWPM_FILTER_CONDITION0 = 40 bytes
///   FWPM_FILTER0           = 200 bytes (action en offset 128)
/// Un tamaño/offset incorrecto hace que FwpmFilterAdd0 falle o corrompa campos.
///
/// GUIDs de capa/condición verificados contra fwpmu.h oficial.
/// </summary>
[SupportedOSPlatform("windows")]
public static class WfpNative
{
    // ---- auth / sesion ----
    public const uint RPC_C_AUTHN_WINNT = 10;
    public const uint RPC_C_AUTHN_DEFAULT = 0xFFFFFFFF;
    public const uint FWPM_SESSION_FLAG_DYNAMIC = 0x0001;
    public const uint INFINITE = 0xFFFFFFFF;

    // ---- flags de persistencia ----
    public const uint FWPM_PROVIDER_FLAG_PERSISTENT = 0x00000001;
    public const uint FWPM_SUBLAYER_FLAG_PERSISTENT = 0x00000001;
    public const uint FWPM_FILTER_FLAG_PERSISTENT = 0x00000001;

    // ---- HRESULTs relevantes ----
    public const uint FWP_E_ALREADY_EXISTS = 0x80320009;
    public const uint FWP_E_FILTER_NOT_FOUND = 0x80320003;
    public const uint FWP_E_NOT_FOUND = 0x80320003;

    // ---- FWP_ACTION_TYPE ----
    // Los tipos block/permit deben llevar el flag TERMINATING (0x1000).
    public const uint FWP_ACTION_FLAG_TERMINATING = 0x00001000;
    public const uint FWP_ACTION_BLOCK = 0x00000001 | FWP_ACTION_FLAG_TERMINATING;   // 0x1001
    public const uint FWP_ACTION_PERMIT = 0x00000002 | FWP_ACTION_FLAG_TERMINATING;  // 0x1002

    // ---- FWP_DATA_TYPE (fwptypes.h, valores oficiales) ----
    // 0=EMPTY 1=UINT8 2=UINT16 3=UINT32 4=UINT64 5=INT8 6=INT16 7=INT32
    // 8=INT64 9=FLOAT 10=DOUBLE 11=BYTE_ARRAY16 12=BYTE_BLOB ...
    public const int FWP_EMPTY = 0;
    public const int FWP_UINT8 = 1;
    public const int FWP_UINT16 = 2;
    public const int FWP_UINT32 = 3;
    public const int FWP_UINT64 = 4;
    public const int FWP_BYTE_BLOB_TYPE = 12;

    // ---- FWP_MATCH_TYPE (valores exactos del enum en fwptypes.h) ----
    // 0=EQUAL 1=GREATER 2=LESS 3=GE 4=LE 5=RANGE 6=FLAGS_ALL_SET
    // 7=FLAGS_ANY_SET 8=FLAGS_NONE_SET 9=EQUAL_CI 10=NOT_EQUAL ...
    public const uint FWP_MATCH_EQUAL = 0;
    public const uint FWP_MATCH_FLAGS_ALL_SET = 6;
    public const uint FWP_MATCH_FLAGS_ANY_SET = 7;
    public const uint FWP_MATCH_FLAGS_NONE_SET = 8;
    public const uint FWP_MATCH_NOT_EQUAL = 10;

    // ---- FWP_CONDITION_FLAG_* ----
    public const uint FWP_CONDITION_FLAG_IS_LOOPBACK = 0x00000001;

    // ---- IP protocol numbers ----
    public const byte IPPROTO_UDP = 17;

    // ---- Layer GUIDs (fwpmu.h) ----
    public static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    public static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    public static readonly Guid FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 = new("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
    public static readonly Guid FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 = new("a3b42c97-9f04-4672-b87e-cee9c483257f");

    // ---- Condition GUIDs (fwpmu.h) ----
    public static readonly Guid FWPM_CONDITION_IP_REMOTE_PORT = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    public static readonly Guid FWPM_CONDITION_IP_LOCAL_PORT = new("0c1ba1af-5765-453f-af22-a8f791ac775b");
    public static readonly Guid FWPM_CONDITION_IP_PROTOCOL = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    public static readonly Guid FWPM_CONDITION_FLAGS = new("632ce23b-5167-435c-86d7-e903684aa80c");
    public static readonly Guid FWPM_CONDITION_ALE_APP_ID = new("d78e1e87-8644-4ea5-9437-d809ecefc971");

    // ===================== STRUCTS =====================

    // Usamos IntPtr (no string) para evitar fallos de marshaling de strings
    // anidados dentro de structs Explicit. Se asignan con Marshal.StringToHGlobalUni.
    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_DISPLAY_DATA0
    {
        public IntPtr name;
        public IntPtr description;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_BYTE_BLOB
    {
        public uint size;
        public IntPtr data;
    }

    // 16 bytes: type(4) + pad(4) + union(8). En el SDK la union de FWP_VALUE0
    // contiene PUNTEROS (FWP_BYTE_BLOB*), no un blob embebido -> 8 bytes.
    [StructLayout(LayoutKind.Explicit, Size = 16)]
    public struct FWP_VALUE0
    {
        [FieldOffset(0)] public int type;
        [FieldOffset(8)] public byte uint8;
        [FieldOffset(8)] public ushort uint16;
        [FieldOffset(8)] public uint uint32;
        [FieldOffset(8)] public ulong uint64;
        [FieldOffset(8)] public IntPtr byteBlob;
    }

    // 16 bytes: type(4) + pad(4) + union(8). Todos los miembros de la union
    // (byteBlob, v4/v6 addr, range...) son PUNTEROS -> 8 bytes.
    [StructLayout(LayoutKind.Explicit, Size = 16)]
    public struct FWP_CONDITION_VALUE0
    {
        [FieldOffset(0)] public int type;
        [FieldOffset(8)] public byte uint8;
        [FieldOffset(8)] public ushort uint16;
        [FieldOffset(8)] public uint uint32;
        [FieldOffset(8)] public ulong uint64;
        [FieldOffset(8)] public IntPtr byteBlob;
    }

    [StructLayout(LayoutKind.Explicit, Size = 20)]
    public struct FWPM_ACTION0
    {
        [FieldOffset(0)] public uint type;
        [FieldOffset(4)] public Guid filterType;
    }

    // 40 bytes: fieldKey(16) + matchType(4) + pad(4) + conditionValue(16)
    [StructLayout(LayoutKind.Explicit, Size = 40)]
    public struct FWPM_FILTER_CONDITION0
    {
        [FieldOffset(0)] public Guid fieldKey;
        [FieldOffset(16)] public uint matchType;
        [FieldOffset(24)] public FWP_CONDITION_VALUE0 conditionValue;
    }

    // 200 bytes. action en offset 128 (FWP_VALUE0 = 16 bytes).
    [StructLayout(LayoutKind.Explicit, Size = 200)]
    public struct FWPM_FILTER0
    {
        [FieldOffset(0)] public Guid filterKey;
        [FieldOffset(16)] public FWPM_DISPLAY_DATA0 displayData;
        [FieldOffset(32)] public uint flags;
        [FieldOffset(40)] public IntPtr providerKey;
        [FieldOffset(48)] public FWP_BYTE_BLOB providerData;
        [FieldOffset(64)] public Guid layerKey;
        [FieldOffset(80)] public Guid subLayerKey;
        [FieldOffset(96)] public FWP_VALUE0 weight;
        [FieldOffset(112)] public uint numFilterConditions;
        [FieldOffset(120)] public IntPtr filterCondition;
        [FieldOffset(128)] public FWPM_ACTION0 action;
        [FieldOffset(152)] public Guid providerContextKey;
        [FieldOffset(152)] public ulong providerContextId;
        [FieldOffset(168)] public IntPtr reserved;
        [FieldOffset(176)] public ulong filterId;
        [FieldOffset(184)] public FWP_VALUE0 effectiveWeight;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_SUBLAYER0
    {
        public Guid subLayerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public ushort weight;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_PROVIDER0
    {
        public Guid providerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public FWP_BYTE_BLOB providerData;
        public IntPtr serviceName;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_SESSION0
    {
        public Guid sessionKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public uint txnWaitTimeoutInMSec;
        public uint processId;
        public IntPtr sid;
        [MarshalAs(UnmanagedType.LPWStr)] public string? username;
        public int kernelMode;
    }

    // ===================== NET EVENTS (FWP_NET_EVENT4, Win10 2004+) =====================

    public const uint FWP_NET_EVENT_FLAG_NONE = 0x00000000;
    public const uint FWPM_NET_EVENT_LISTENER_IPV4 = 0x00000008;

    public enum FWP_NET_EVENT_TYPE : uint
    {
        FWP_NET_EVENT_TYPE_INVALID = 0,
        FWP_NET_EVENT_TYPE_CLASSIFY_DROP = 1,
        FWP_NET_EVENT_TYPE_CLASSIFY_ALLOW = 2,
        FWP_NET_EVENT_TYPE_CLASSIFY_DROP_MAC = 3,
        FWP_NET_EVENT_TYPE_IPSEC_KERNEL_DROP = 4,
        FWP_NET_EVENT_TYPE_IPSEC_DOSP_DROP = 5,
        FWP_NET_EVENT_TYPE_CLASSIFY_ALE_REAUTH_DROP = 6,
        FWP_NET_EVENT_TYPE_CAPABILITY_DROP = 7,
        FWP_NET_EVENT_TYPE_CLASSIFY_DROP_2 = 8,
        FWP_NET_EVENT_TYPE_MAX = 9,
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_NET_EVENT_HEADER4
    {
        public FWP_IP_VERSION ipVersion;
        public FWP_NET_EVENT_TYPE eventType;
        public ulong timestamp;       // FILETIME (100ns desde 1601)
        public IntPtr appId;          // FWP_BYTE_BLOB*
        public uint ipProtocol;
        public ushort localPort;
        public ushort ipRemotePort;
        public uint scopeId;
        public FWP_BYTE_BLOB localAddr;   // union ipv4/ipv6 (16 bytes)
        public FWP_BYTE_BLOB remoteAddr;  // union ipv4/ipv6 (16 bytes)
        public uint localAddrv6;          // byte[16]
        public uint remoteAddrv6;        // byte[16]
    }

    [StructLayout(LayoutKind.Explicit, Size = 56)]
    public struct FWP_NET_EVENT_UNION4
    {
        [FieldOffset(0)] public FWP_NET_EVENT_CLASSIFY_DROP0 classifyDrop;
        [FieldOffset(0)] public FWP_NET_EVENT_CLASSIFY_ALLOW0 classifyAllow;
        [FieldOffset(0)] public FWP_NET_EVENT_CLASSIFY_DROP0 classifyDropMac;
        [FieldOffset(0)] public FWP_NET_EVENT_CLASSIFY_ALLOW0 capabilityDrop;
        [FieldOffset(0)] public FWP_NET_EVENT_CLASSIFY_DROP0 classifyAleReauthDrop;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_NET_EVENT_CLASSIFY_DROP0
    {
        public uint filterId;
        public uint layerId;
        public ushort reauthReason;
        public ushort originalProfile;
        public ushort currentProfile;
        public ushort msFwpDirection;
        public uint isLoopback;
        public FWP_BYTE_BLOB rawContext;
        public FWP_BYTE_BLOB remoteAddr;   // byte[16]
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_NET_EVENT_CLASSIFY_ALLOW0
    {
        public uint filterId;
        public uint layerId;
        public ushort reauthReason;
        public ushort originalProfile;
        public ushort currentProfile;
        public ushort msFwpDirection;
        public uint isLoopback;
        public FWP_BYTE_BLOB rawContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_NET_EVENT4
    {
        public FWP_NET_EVENT_HEADER4 header;
        public FWP_NET_EVENT_UNION4 union4;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_NET_EVENT_ENUM_TEMPLATE4
    {
        public FWP_NET_EVENT_TYPE eventType;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_NET_EVENT_SUBSCRIPTION0
    {
        public IntPtr enumTemplate;   // FWP_NET_EVENT_ENUM_TEMPLATE4*
        public uint flags;
        public Guid sessionKey;       // no usado (0)
        public Guid providerKey;      // provider a filtrar (Guid* si flags & 0x8)
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_NET_EVENT_ARRAY4
    {
        public uint numEvents;
        public IntPtr events;         // FWP_NET_EVENT4*
    }

    public enum FWP_IP_VERSION : uint
    {
        FWP_IP_VERSION_V4 = 0,
        FWP_IP_VERSION_V6 = 1,
        FWP_IP_VERSION_NONE = 2,
        FWP_IP_VERSION_MAX = 3,
    }

    public delegate void FwpNetEventCallback4(
        IntPtr context,
        IntPtr eventArray);   // FWP_NET_EVENT_ARRAY4*

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmNetEventSubscribe4(
        IntPtr engineHandle,
        in FWP_NET_EVENT_SUBSCRIPTION0 subscription,
        FwpNetEventCallback4 callback,
        IntPtr context,
        out IntPtr subscriptionHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmNetEventUnsubscribe0(
        IntPtr engineHandle,
        IntPtr subscriptionHandle);

    // ===================== BORRADO POR GUID (boton de panico / limpieza) =====================

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterDeleteByKey0(
        IntPtr engineHandle,
        in Guid key);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmSubLayerDeleteByKey0(
        IntPtr engineHandle,
        in Guid key);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmProviderDeleteByKey0(
        IntPtr engineHandle,
        in Guid key);

    // ---- Enumeracion de filtros (para limpieza por sublayer) ----
    public enum FWP_FILTER_ENUM_TYPE : uint
    {
        FWP_FILTER_ENUM_BY_KEY = 0,
        FWP_FILTER_ENUM_BY_LAYER = 1,
        BY_SUBLAYER2 = 2,
    }

    public const uint FWP_FILTER_ENUM_FLAG_BEST_TERMINATING = 0x00000010;

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_FILTER_ENUM_TEMPLATE0
    {
        public IntPtr providerKey;     // GUID* (NULL = cualquiera)
        public Guid layerKey;
        public FWP_FILTER_ENUM_TYPE enumType;
        public uint flags;
        public Guid subLayerKey;
    }

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterCreateEnumHandle0(
        IntPtr engineHandle,
        IntPtr enumTemplate,
        out IntPtr enumHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterEnum0(
        IntPtr engineHandle,
        IntPtr enumHandle,
        uint numEntriesRequested,
        out IntPtr entries,
        out uint numEntriesReturned);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterDestroyEnumHandle0(
        IntPtr engineHandle,
        IntPtr enumHandle);

    // ===================== P/INVOKE =====================

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern uint FwpmEngineOpen0(
        string? serverName,
        uint authnService,
        IntPtr authIdentity,
        in FWPM_SESSION0 session,
        out IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern uint FwpmProviderAdd0(
        IntPtr engineHandle,
        in FWPM_PROVIDER0 provider,
        IntPtr sd);

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern uint FwpmSubLayerAdd0(
        IntPtr engineHandle,
        in FWPM_SUBLAYER0 subLayer,
        IntPtr sd);

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern uint FwpmFilterAdd0(
        IntPtr engineHandle,
        in FWPM_FILTER0 filter,
        IntPtr sd,
        out ulong id);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);

    // Transacciones para agrupar altas de forma atómica.
    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

    // Convierte ruta de ejecutable -> appId (byte blob). Liberar con FwpmFreeMemory0.
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern uint FwpmGetAppIdFromFileName0(
        [MarshalAs(UnmanagedType.LPWStr)] string fileName,
        out IntPtr appId);

    [DllImport("fwpuclnt.dll")]
    public static extern void FwpmFreeMemory0(ref IntPtr p);
}
