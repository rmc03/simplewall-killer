using System.Collections.Concurrent;
using System.Threading;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;

namespace NetGuard.Core.Monitoring;

public sealed class NetworkMonitor : IDisposable
{
    private const string SessionName = "NetGuard-ETW-Session";

    private readonly TraceEventSession _session;
    private readonly ConcurrentDictionary<int, ProcessNetworkStats> _stats = new();
    private readonly Timer _timer;
    private readonly CancellationTokenSource _cts = new();
    private Task? _processingTask;
    private bool _disposed;

    public event EventHandler<IReadOnlyDictionary<int, ProcessNetworkStats>>? StatsUpdated;

    public NetworkMonitor()
    {
        if (TraceEventSession.IsElevated() != true)
        {
            throw new NetGuardException("Se requieren privilegios de administrador para monitorear la red");
        }

        var activeSessions = TraceEventSession.GetActiveSessionNames();
        if (activeSessions != null && activeSessions.Contains(SessionName))
        {
            new TraceEventSession(SessionName) { StopOnDispose = true }.Stop();
        }

        _session = new TraceEventSession(SessionName)
        {
            StopOnDispose = true
        };

        _session.EnableKernelProvider(KernelTraceEventParser.Keywords.NetworkTCPIP);

        _session.Source.Kernel.TcpIpSend += OnTcpIpSend;
        _session.Source.Kernel.TcpIpSendIPV6 += OnTcpIpSendV6;
        _session.Source.Kernel.TcpIpRecv += OnTcpIpRecv;
        _session.Source.Kernel.TcpIpRecvIPV6 += OnTcpIpRecvV6;
        _session.Source.Kernel.UdpIpSend += OnUdpIpSend;
        _session.Source.Kernel.UdpIpSendIPV6 += OnUdpIpSendV6;
        _session.Source.Kernel.UdpIpRecv += OnUdpIpRecv;
        _session.Source.Kernel.UdpIpRecvIPV6 += OnUdpIpRecvV6;

        _processingTask = Task.Run((Action)(() => { _session.Source.Process(); }));

        _timer = new Timer(OnTimer, null, 1000, 1000);
    }

    private void OnTcpIpSend(TcpIpSendTraceData data) => Add(data.ProcessID, data.size, sent: true);
    private void OnTcpIpSendV6(TcpIpV6SendTraceData data) => Add(data.ProcessID, data.size, sent: true);
    private void OnTcpIpRecv(TcpIpTraceData data) => Add(data.ProcessID, data.size, sent: false);
    private void OnTcpIpRecvV6(TcpIpV6TraceData data) => Add(data.ProcessID, data.size, sent: false);
    private void OnUdpIpSend(UdpIpTraceData data) => Add(data.ProcessID, data.size, sent: true);
    private void OnUdpIpSendV6(UpdIpV6TraceData data) => Add(data.ProcessID, data.size, sent: true);
    private void OnUdpIpRecv(UdpIpTraceData data) => Add(data.ProcessID, data.size, sent: false);
    private void OnUdpIpRecvV6(UpdIpV6TraceData data) => Add(data.ProcessID, data.size, sent: false);

    private void Add(int processId, int size, bool sent)
    {
        if (processId <= 0)
        {
            return;
        }

        var entry = _stats.GetOrAdd(processId, pid => new ProcessNetworkStats { ProcessId = pid });
        if (sent)
        {
            entry.AddSent(size);
        }
        else
        {
            entry.AddRecv(size);
        }
    }

    private void OnTimer(object? state)
    {
        var snapshot = new Dictionary<int, ProcessNetworkStats>(_stats.Count);
        foreach (var kvp in _stats)
        {
            var s = kvp.Value;
            snapshot[kvp.Key] = new ProcessNetworkStats
            {
                ProcessId = s.ProcessId,
                BytesSentTotal = s.BytesSentTotal,
                BytesReceivedTotal = s.BytesReceivedTotal,
                BytesSentDelta = s.ExchangeSentDelta(),
                BytesReceivedDelta = s.ExchangeReceivedDelta()
            };
        }

        StatsUpdated?.Invoke(this, snapshot);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _cts.Cancel();
        _timer.Dispose();

        try
        {
            _session.Stop();
        }
        catch
        {
            // ignored on dispose
        }

        _session.Dispose();
        _cts.Dispose();
    }
}
