using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Threading;
using NetGuard.Core;
using NetGuard.Core.Blocking;
using NetGuard.Core.Discovery;
using NetGuard.Core.Monitoring;
using NetGuard.App.Services;

namespace NetGuard.App;

public sealed class MainViewModel : INotifyPropertyChanged, IDisposable
{
    private readonly SynchronizationContext _uiContext;
    private readonly NetworkMonitor _monitor;
    private readonly WfpFirewallManager _firewall;
    private readonly AppMonitorCoordinator _coordinator;
    private readonly ObservableCollection<AppInfo> _apps = new();

    /// <summary>
    /// Index by ExecutablePath (case-insensitive) — one UI AppInfo per unique app.
    /// Mutating existing entries instead of replacing them keeps DataGrid bindings alive.
    /// </summary>
    private readonly Dictionary<string, AppInfo> _viewIndex =
        new(StringComparer.OrdinalIgnoreCase);

    private int _activeAppsCount;
    private int _totalAppsCount;
    private int _blockedAppsCount;
    private int _idleAppsCount;

    public ObservableCollection<AppInfo> Apps => _apps;

    public int ActiveAppsCount
    {
        get => _activeAppsCount;
        private set => SetField(ref _activeAppsCount, value);
    }

    public int TotalAppsCount
    {
        get => _totalAppsCount;
        private set => SetField(ref _totalAppsCount, value);
    }

    public int BlockedAppsCount
    {
        get => _blockedAppsCount;
        private set => SetField(ref _blockedAppsCount, value);
    }

    public int IdleAppsCount
    {
        get => _idleAppsCount;
        private set => SetField(ref _idleAppsCount, value);
    }

    public MainViewModel(SettingsService settingsService, AppSettings settings)
    {
        _uiContext = SynchronizationContext.Current ?? new SynchronizationContext();
        _monitor = new NetworkMonitor();
        _firewall = new WfpFirewallManager(persistent: settings.PersistentWfpFilters);

        // Migración única COM -> WFP (Fase C.2).
        if (!settings.WfpMigrationDone)
        {
            FirewallMigration.MigrateComRulesToWfp(_firewall);
            settings.WfpMigrationDone = true;
            settingsService.Save(settings);
        }

        _coordinator = new AppMonitorCoordinator(_monitor, _firewall);
        _coordinator.AppsUpdated += OnAppsUpdated;
    }

    private void OnAppsUpdated(object? sender, EventArgs e)
    {
        _uiContext.Post(_ =>
        {
            var current = _coordinator.GetApps();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            int active = 0;
            int blocked = 0;
            int idle = 0;

            foreach (var src in current)
            {
                if (src.ExecutablePath == null)
                {
                    continue;
                }

                seen.Add(src.ExecutablePath);

                if (!_viewIndex.TryGetValue(src.ExecutablePath, out var dst))
                {
                    // New app — create a UI-side AppInfo and add to the collection
                    dst = new AppInfo { ExecutablePath = src.ExecutablePath };
                    _viewIndex[src.ExecutablePath] = dst;
                    _apps.Add(dst);
                }

                // Mutate existing UI AppInfo — keeps DataGrid row bindings alive,
                // which means INotifyPropertyChanged actually reaches the UI.
                dst.DisplayName = src.DisplayName;
                dst.IsBlocked = src.IsBlocked;
                dst.State = src.State;
                dst.FirstSeenUtc = src.FirstSeenUtc;
                dst.BytesSentTotal = src.BytesSentTotal;
                dst.BytesReceivedTotal = src.BytesReceivedTotal;
                dst.BytesSentPerSec = src.BytesSentPerSec;
                dst.BytesReceivedPerSec = src.BytesReceivedPerSec;

                // Sync PIDs
                lock (dst.ProcessIds)
                {
                    dst.ProcessIds.Clear();
                    lock (src.ProcessIds)
                    {
                        foreach (var pid in src.ProcessIds)
                        {
                            dst.ProcessIds.Add(pid);
                        }
                    }
                }

                // Stats counters
                if (src.BytesSentPerSec > 0 || src.BytesReceivedPerSec > 0)
                {
                    active++;
                }
                else
                {
                    idle++;
                }

                if (src.IsBlocked)
                {
                    blocked++;
                }
            }

            // Remove apps that are no longer reported (shouldn't happen with
            // the new "keep rows forever" logic, but defensive)
            foreach (var path in _viewIndex.Keys.ToList())
            {
                if (!seen.Contains(path))
                {
                    _apps.Remove(_viewIndex[path]);
                    _viewIndex.Remove(path);
                }
            }

            TotalAppsCount = _apps.Count;
            ActiveAppsCount = active;
            BlockedAppsCount = blocked;
            IdleAppsCount = idle;
        }, null);
    }

    public void ToggleBlock(AppInfo app) => _coordinator.ToggleBlock(app);

    public void SetBlocked(AppInfo app, bool blocked) => _coordinator.SetBlocked(app, blocked);

    public void Dispose()
    {
        _coordinator.AppsUpdated -= OnAppsUpdated;
        _coordinator.Dispose();
        _monitor.Dispose();
        _firewall.Dispose();
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
    }

    private bool SetField<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return false;
        }

        field = value;
        OnPropertyChanged(propertyName);
        return true;
    }
}
