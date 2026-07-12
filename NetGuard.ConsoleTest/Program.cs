using NetGuard.Core;
using NetGuard.Core.Monitoring;

try
{
    using var monitor = new NetworkMonitor();
    monitor.StatsUpdated += OnStatsUpdated;

    Console.WriteLine("NetGuard ETW monitor iniciado. Abre un navegador y carga una pagina.");
    Console.WriteLine("Presiona ENTER para salir.");
    Console.ReadLine();
}
catch (NetGuardException ex)
{
    Console.Error.WriteLine($"Error: {ex.Message}");
    Console.Error.WriteLine("Ejecuta esta consola como administrador.");
    Environment.Exit(1);
}

static void OnStatsUpdated(object? sender, IReadOnlyDictionary<int, ProcessNetworkStats> stats)
{
    Console.Clear();
    Console.WriteLine($"{"PID",-8} {"Proceso",-30} {"↓ B/s",-14} {"↑ B/s",-14}");
    Console.WriteLine(new string('-', 70));

    foreach (var kvp in stats.OrderByDescending(s => s.Value.BytesReceivedDelta + s.Value.BytesSentDelta))
    {
        var s = kvp.Value;
        var path = ProcessResolver.GetExecutablePath(s.ProcessId);
        var name = path == null ? $"pid:{s.ProcessId}" : System.IO.Path.GetFileName(path);
        Console.WriteLine($"{s.ProcessId,-8} {name,-30} {s.BytesReceivedDelta,-14} {s.BytesSentDelta,-14}");
    }
}
