using System.Collections.Concurrent;
using System.Diagnostics;
using NetGuard.Core.Monitoring;

namespace NetGuard.Core.Discovery;

public sealed class AppDiscoveryService : IDisposable
{
    private readonly NetworkMonitor _monitor;

    private readonly ConcurrentDictionary<int, AppInfo> _apps = new();

    public event EventHandler? AppsUpdated;

    public AppDiscoveryService(NetworkMonitor monitor)
    {
        _monitor = monitor;
        _monitor.StatsUpdated += OnStatsUpdated;
    }

    public IReadOnlyCollection<AppInfo> GetApps() => _apps.Values.ToArray();

    private void OnStatsUpdated(object? sender, IReadOnlyDictionary<int, ProcessNetworkStats> stats)
    {
        foreach (var kvp in stats)
        {
            var pid = kvp.Key;
            var net = kvp.Value;

            var path = ProcessResolver.GetExecutablePath(pid);
            if (path == null)
            {
                continue;
            }

            var app = _apps.GetOrAdd(pid, _ => new AppInfo { ProcessId = pid });
            app.ExecutablePath = path;
            app.DisplayName = ResolveDisplayName(pid, path);
            app.BytesSentTotal = net.BytesSentTotal;
            app.BytesReceivedTotal = net.BytesReceivedTotal;
            app.BytesSentPerSec = net.BytesSentDelta;
            app.BytesReceivedPerSec = net.BytesReceivedDelta;
        }

        AppsUpdated?.Invoke(this, EventArgs.Empty);
    }

    private static string ResolveDisplayName(int pid, string path)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            var description = process.MainModule?.FileVersionInfo.FileDescription;
            if (!string.IsNullOrWhiteSpace(description))
            {
                return description;
            }
        }
        catch (System.ComponentModel.Win32Exception)
        {
        }
        catch (InvalidOperationException)
        {
        }
        catch (ArgumentException)
        {
        }

        return System.IO.Path.GetFileName(path);
    }

    public void Dispose()
    {
        _monitor.StatsUpdated -= OnStatsUpdated;
    }
}
