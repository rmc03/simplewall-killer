using System.Collections.ObjectModel;
using System.Threading;
using NetGuard.Core;
using NetGuard.Core.Blocking;
using NetGuard.Core.Discovery;
using NetGuard.Core.Monitoring;

namespace NetGuard.App;

public sealed class MainViewModel : IDisposable
{
    private readonly SynchronizationContext _uiContext;
    private readonly NetworkMonitor _monitor;
    private readonly AppMonitorCoordinator _coordinator;
    private readonly ObservableCollection<AppInfo> _apps = new();
    private readonly Dictionary<int, AppInfo> _viewIndex = new();

    public ObservableCollection<AppInfo> Apps => _apps;

    public MainViewModel()
    {
        _uiContext = SynchronizationContext.Current ?? new SynchronizationContext();
        _monitor = new NetworkMonitor();
        _coordinator = new AppMonitorCoordinator(_monitor, new FirewallRuleManager());
        _coordinator.AppsUpdated += OnAppsUpdated;
    }

    private void OnAppsUpdated(object? sender, EventArgs e)
    {
        _uiContext.Post(_ =>
        {
            var current = _coordinator.GetApps();
            var seen = new HashSet<int>();

            foreach (var src in current)
            {
                seen.Add(src.ProcessId);
                if (!_viewIndex.TryGetValue(src.ProcessId, out var dst))
                {
                    dst = new AppInfo { ProcessId = src.ProcessId };
                    _viewIndex[src.ProcessId] = dst;
                    _apps.Add(dst);
                }

                dst.ExecutablePath = src.ExecutablePath;
                dst.DisplayName = src.DisplayName;
                dst.IsBlocked = src.IsBlocked;
                dst.BytesSentTotal = src.BytesSentTotal;
                dst.BytesReceivedTotal = src.BytesReceivedTotal;
                dst.BytesSentPerSec = src.BytesSentPerSec;
                dst.BytesReceivedPerSec = src.BytesReceivedPerSec;
            }

            foreach (var pid in _viewIndex.Keys.ToList())
            {
                if (!seen.Contains(pid))
                {
                    _apps.Remove(_viewIndex[pid]);
                    _viewIndex.Remove(pid);
                }
            }
        }, null);
    }

    public void ToggleBlock(AppInfo app) => _coordinator.ToggleBlock(app);

    public void SetBlocked(AppInfo app, bool blocked) => _coordinator.SetBlocked(app, blocked);

    public void Dispose()
    {
        _coordinator.AppsUpdated -= OnAppsUpdated;
        _coordinator.Dispose();
        _monitor.Dispose();
    }
}
