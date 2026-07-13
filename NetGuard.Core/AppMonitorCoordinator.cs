using NetGuard.Core.Blocking;
using NetGuard.Core.Discovery;
using NetGuard.Core.Monitoring;

namespace NetGuard.Core;

public sealed class AppMonitorCoordinator : IDisposable
{
    private readonly FirewallRuleManager _firewall;
    private readonly AppDiscoveryService _discovery;
    private HashSet<string> _blockedExecutables;

    public event EventHandler? AppsUpdated;

    public AppMonitorCoordinator(NetworkMonitor monitor, FirewallRuleManager firewall)
    {
        _firewall = firewall;
        _discovery = new AppDiscoveryService(monitor);
        _blockedExecutables = new HashSet<string>(_firewall.GetAllBlockedExecutables(), StringComparer.OrdinalIgnoreCase);
        _discovery.AppsUpdated += OnAppsUpdated;
    }

    public IReadOnlyCollection<AppInfo> GetApps() => _discovery.GetApps();

    private void OnAppsUpdated(object? sender, EventArgs e)
    {
        foreach (var app in _discovery.GetApps())
        {
            if (app.ExecutablePath != null)
            {
                var isBlocked = _blockedExecutables.Contains(app.ExecutablePath);
                app.IsBlocked = isBlocked;

                // Don't override Protected state set by AppDiscoveryService
                if (app.State != AppState.Protected)
                {
                    app.State = isBlocked ? AppState.Blocked : AppState.Allowed;
                }
            }
        }

        AppsUpdated?.Invoke(this, EventArgs.Empty);
    }

    public void ToggleBlock(AppInfo app)
    {
        if (app.ExecutablePath == null)
        {
            return;
        }

        if (app.IsBlocked)
        {
            SetBlocked(app, false);
        }
        else
        {
            SetBlocked(app, true);
        }
    }

    public void SetBlocked(AppInfo app, bool blocked)
    {
        if (app.ExecutablePath == null)
        {
            return;
        }

        // Don't allow blocking protected system processes
        if (app.State == AppState.Protected)
        {
            return;
        }

        if (blocked)
        {
            _firewall.BlockApplication(app.ExecutablePath);
            _blockedExecutables.Add(app.ExecutablePath);
            app.IsBlocked = true;
            app.State = AppState.Blocked;
        }
        else
        {
            _firewall.UnblockApplication(app.ExecutablePath);
            _blockedExecutables.Remove(app.ExecutablePath);
            app.IsBlocked = false;
            app.State = AppState.Allowed;
        }
    }

    public void Dispose()
    {
        _discovery.AppsUpdated -= OnAppsUpdated;
        _discovery.Dispose();
    }
}
