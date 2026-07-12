using System.Collections.Concurrent;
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
                app.IsBlocked = _blockedExecutables.Contains(app.ExecutablePath);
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
            _firewall.UnblockApplication(app.ExecutablePath);
            _blockedExecutables.Remove(app.ExecutablePath);
            app.IsBlocked = false;
        }
        else
        {
            _firewall.BlockApplication(app.ExecutablePath);
            _blockedExecutables.Add(app.ExecutablePath);
            app.IsBlocked = true;
        }
    }

    public void Dispose()
    {
        _discovery.AppsUpdated -= OnAppsUpdated;
        _discovery.Dispose();
    }
}
