using NetGuard.Core;
using NetGuard.Core.Discovery;
using NetGuard.Core.Monitoring;

try
{
    using var monitor = new NetworkMonitor();
    using var discovery = new AppDiscoveryService(monitor);
    discovery.AppsUpdated += OnAppsUpdated;

    Console.WriteLine("NetGuard ETW monitor + discovery iniciado. Abre un navegador y carga una pagina.");
    Console.WriteLine("Presiona ENTER para salir.");
    Console.ReadLine();
}
catch (NetGuardException ex)
{
    Console.Error.WriteLine($"Error: {ex.Message}");
    Console.Error.WriteLine("Ejecuta esta consola como administrador.");
    Environment.Exit(1);
}

static void OnAppsUpdated(object? sender, EventArgs e)
{
    if (sender is not AppDiscoveryService discovery)
    {
        return;
    }

    var apps = discovery.GetApps()
        .OrderByDescending(a => a.BytesReceivedPerSec + a.BytesSentPerSec)
        .ToList();

    Console.Clear();
    Console.WriteLine($"{"PID",-8} {"Nombre",-28} {"↓ B/s",-12} {"↑ B/s",-12} {"Bloqueado",-10}");
    Console.WriteLine(new string('-', 74));

    foreach (var a in apps)
    {
        var name = a.DisplayName ?? a.ExecutablePath ?? $"pid:{a.ProcessId}";
        Console.WriteLine($"{a.ProcessId,-8} {Truncate(name, 28),-28} {a.BytesReceivedPerSec,-12} {a.BytesSentPerSec,-12} {(a.IsBlocked ? "si" : "no"),-10}");
    }
}

static string Truncate(string value, int max)
{
    return value.Length <= max ? value : value[..(max - 1)] + "…";
}
