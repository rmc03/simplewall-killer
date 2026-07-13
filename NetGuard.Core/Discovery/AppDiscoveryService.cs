using System.Collections.Concurrent;
using System.Diagnostics;
using NetGuard.Core.Monitoring;

namespace NetGuard.Core.Discovery;

public sealed class AppDiscoveryService : IDisposable
{
    private readonly NetworkMonitor _monitor;
    private readonly AppRegistry _registry = new();

    /// <summary>
    /// Keyed by executable path (case-insensitive) — one entry per unique app,
    /// regardless of how many PIDs are running that executable.
    /// </summary>
    private readonly ConcurrentDictionary<string, AppInfo> _apps =
        new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Well-known system executables whose toggle should be disabled.
    /// </summary>
    private static readonly HashSet<string> ProtectedExecutables =
        new(StringComparer.OrdinalIgnoreCase)
        {
            "svchost.exe",
            "System",
            "wininit.exe",
            "services.exe",
            "lsass.exe"
        };

    private DateTime _lastPidCleanup = DateTime.UtcNow;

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

            var app = _apps.GetOrAdd(path, p => new AppInfo
            {
                ExecutablePath = p,
                DisplayName = ResolveDisplayName(pid, p),
                FirstSeenUtc = _registry.GetOrRegister(p)
            });

            // Track this PID under the existing AppInfo
            lock (app.ProcessIds)
            {
                app.ProcessIds.Add(pid);
            }

            // Update the display name if we didn't have a good one yet
            if (app.DisplayName == null || app.DisplayName == System.IO.Path.GetFileName(path))
            {
                app.DisplayName = ResolveDisplayName(pid, path);
            }

            // Mark protected system processes
            var fileName = System.IO.Path.GetFileName(path);
            if (ProtectedExecutables.Contains(fileName))
            {
                app.State = AppState.Protected;
            }

            // Accumulate traffic — the stats from NetworkMonitor already hold running totals per PID.
            // For the per-second delta, we sum across all PIDs of this app each tick.
            // For the total, we take the max of current value vs. the per-PID total
            // (since NetworkMonitor tracks totals per PID, we need to aggregate).
            app.BytesSentPerSec = CalculatePerSecForApp(app, stats, sent: true);
            app.BytesReceivedPerSec = CalculatePerSecForApp(app, stats, sent: false);
            app.BytesSentTotal = CalculateTotalForApp(app, stats, sent: true);
            app.BytesReceivedTotal = CalculateTotalForApp(app, stats, sent: false);
        }

        CleanupDeadPids();
        AppsUpdated?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>
    /// Sums the per-second delta across all PIDs belonging to this app.
    /// </summary>
    private static long CalculatePerSecForApp(AppInfo app, IReadOnlyDictionary<int, ProcessNetworkStats> stats, bool sent)
    {
        long total = 0;
        int[] pids;
        lock (app.ProcessIds)
        {
            pids = app.ProcessIds.ToArray();
        }

        foreach (var pid in pids)
        {
            if (stats.TryGetValue(pid, out var s))
            {
                total += sent ? s.BytesSentDelta : s.BytesReceivedDelta;
            }
        }

        return total;
    }

    /// <summary>
    /// Sums the total bytes across all PIDs belonging to this app.
    /// </summary>
    private static long CalculateTotalForApp(AppInfo app, IReadOnlyDictionary<int, ProcessNetworkStats> stats, bool sent)
    {
        long total = 0;
        int[] pids;
        lock (app.ProcessIds)
        {
            pids = app.ProcessIds.ToArray();
        }

        foreach (var pid in pids)
        {
            if (stats.TryGetValue(pid, out var s))
            {
                total += sent ? s.BytesSentTotal : s.BytesReceivedTotal;
            }
        }

        return total;
    }

    /// <summary>
    /// Every ~5 seconds, remove PIDs that no longer exist from each AppInfo.
    /// The AppInfo itself is NOT removed — totals persist for the entire session.
    /// </summary>
    private void CleanupDeadPids()
    {
        if ((DateTime.UtcNow - _lastPidCleanup).TotalSeconds < 5)
        {
            return;
        }

        _lastPidCleanup = DateTime.UtcNow;

        HashSet<int> alive;
        try
        {
            alive = new HashSet<int>(Process.GetProcesses().Select(p => p.Id));
        }
        catch
        {
            return;
        }

        foreach (var app in _apps.Values)
        {
            lock (app.ProcessIds)
            {
                app.ProcessIds.RemoveWhere(pid => !alive.Contains(pid));
            }
        }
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
