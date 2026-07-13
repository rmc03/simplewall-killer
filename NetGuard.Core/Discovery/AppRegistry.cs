using System.Text.Json;

namespace NetGuard.Core.Discovery;

/// <summary>
/// Persists the first-seen timestamp for each known executable path.
/// Stored in %LOCALAPPDATA%\NetGuard\app-registry.json.
/// </summary>
public sealed class AppRegistry
{
    private static readonly string FilePath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "NetGuard",
        "app-registry.json");

    private readonly Dictionary<string, DateTime> _entries = new(StringComparer.OrdinalIgnoreCase);

    public AppRegistry()
    {
        Load();
    }

    /// <summary>
    /// Returns the persisted FirstSeenUtc for the given path,
    /// or registers it as "now" if this is the first time we see it.
    /// </summary>
    public DateTime GetOrRegister(string executablePath)
    {
        lock (_entries)
        {
            if (_entries.TryGetValue(executablePath, out var existing))
            {
                return existing;
            }

            var now = DateTime.UtcNow;
            _entries[executablePath] = now;
            Save();
            return now;
        }
    }

    private void Load()
    {
        try
        {
            if (File.Exists(FilePath))
            {
                var json = File.ReadAllText(FilePath);
                var data = JsonSerializer.Deserialize<Dictionary<string, DateTime>>(json);
                if (data != null)
                {
                    foreach (var kvp in data)
                    {
                        _entries[kvp.Key] = kvp.Value;
                    }
                }
            }
        }
        catch
        {
            // Corrupted file — start fresh
        }
    }

    private void Save()
    {
        try
        {
            var dir = Path.GetDirectoryName(FilePath)!;
            if (!Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var json = JsonSerializer.Serialize(_entries, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(FilePath, json);
        }
        catch
        {
            // Non-critical — will retry on next registration
        }
    }
}
