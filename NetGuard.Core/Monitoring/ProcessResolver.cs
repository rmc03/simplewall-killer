using System.Diagnostics;
using System.Runtime.Versioning;

namespace NetGuard.Core.Monitoring;

[SupportedOSPlatform("windows")]
public static class ProcessResolver
{
    private static readonly Dictionary<int, string> Cache = new();
    private static DateTime _lastPurge = DateTime.UtcNow;

    public static string? GetExecutablePath(int pid)
    {
        PurgeIfNeeded();

        lock (Cache)
        {
            if (Cache.TryGetValue(pid, out var cached))
            {
                return cached;
            }
        }

        string? path = null;
        try
        {
            using var process = Process.GetProcessById(pid);
            path = process.MainModule?.FileName;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            path = null;
        }
        catch (InvalidOperationException)
        {
            path = null;
        }
        catch (ArgumentException)
        {
            path = null;
        }

        lock (Cache)
        {
            Cache[pid] = path!;
        }

        return path;
    }

    private static void PurgeIfNeeded()
    {
        if ((DateTime.UtcNow - _lastPurge).TotalSeconds < 30)
        {
            return;
        }

        _lastPurge = DateTime.UtcNow;

        HashSet<int> alive;
        try
        {
            alive = new HashSet<int>(Process.GetProcesses().Select(p => p.Id));
        }
        catch
        {
            return;
        }

        lock (Cache)
        {
            foreach (var pid in Cache.Keys.ToList())
            {
                if (!alive.Contains(pid))
                {
                    Cache.Remove(pid);
                }
            }
        }
    }
}
