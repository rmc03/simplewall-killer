using System.Text.Json;

namespace NetGuard.Core.Blocking;

/// <summary>Decisión de firewall tomada por el usuario para una aplicación.</summary>
public enum FirewallDecision
{
    /// <summary>Permitir explícitamente (relevante en modo bloqueo por defecto).</summary>
    Allow,

    /// <summary>Bloquear el tráfico saliente.</summary>
    Block,
}

/// <summary>Entrada persistida por aplicación.</summary>
public sealed class FirewallEntry
{
    public FirewallDecision Decision { get; set; }

    /// <summary>Ids de los filtros WFP asociados (para poder eliminarlos).</summary>
    public List<ulong> FilterIds { get; set; } = new();
}

/// <summary>
/// Persiste las decisiones de firewall por ruta de ejecutable y los ids de
/// los filtros WFP asociados. Almacenado en
/// %LOCALAPPDATA%\NetGuard\firewall.json.
///
/// Es la fuente de verdad para <see cref="WfpFirewallManager"/>: los filtros
/// WFP son persistentes y sobreviven reinicios, pero este store permite mapear
/// ruta -> filterIds para eliminarlos y responder consultas sin enumerar WFP.
/// </summary>
public sealed class FirewallStore
{
    private static readonly string DefaultFilePath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "NetGuard",
        "firewall.json");

    private readonly string _filePath;
    private readonly Dictionary<string, FirewallEntry> _entries =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lock = new();

    public FirewallStore() : this(DefaultFilePath)
    {
    }

    public FirewallStore(string filePath)
    {
        _filePath = filePath;
        Load();
    }

    public bool TryGet(string executablePath, out FirewallEntry entry)
    {
        lock (_lock)
        {
            if (_entries.TryGetValue(executablePath, out var found))
            {
                entry = found;
                return true;
            }
        }

        entry = new FirewallEntry();
        return false;
    }

    public void Set(string executablePath, FirewallDecision decision, IEnumerable<ulong> filterIds)
    {
        lock (_lock)
        {
            _entries[executablePath] = new FirewallEntry
            {
                Decision = decision,
                FilterIds = filterIds.ToList(),
            };
            Save();
        }
    }

    public void Remove(string executablePath)
    {
        lock (_lock)
        {
            if (_entries.Remove(executablePath))
            {
                Save();
            }
        }
    }

    /// <summary>Rutas con decisión <see cref="FirewallDecision.Block"/>.</summary>
    public IReadOnlySet<string> GetBlocked()
    {
        lock (_lock)
        {
            return _entries
                .Where(kvp => kvp.Value.Decision == FirewallDecision.Block)
                .Select(kvp => kvp.Key)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
        }
    }

    /// <summary>Copia inmutable de todas las entradas (ruta -> entrada).</summary>
    public IReadOnlyDictionary<string, FirewallEntry> Snapshot()
    {
        lock (_lock)
        {
            return _entries.ToDictionary(
                kvp => kvp.Key,
                kvp => new FirewallEntry { Decision = kvp.Value.Decision, FilterIds = kvp.Value.FilterIds.ToList() },
                StringComparer.OrdinalIgnoreCase);
        }
    }

    private void Load()
    {
        try
        {
            if (File.Exists(_filePath))
            {
                var json = File.ReadAllText(_filePath);
                var data = JsonSerializer.Deserialize<Dictionary<string, FirewallEntry>>(json);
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
            // Archivo corrupto — empezar limpio.
        }
    }

    private void Save()
    {
        try
        {
            var dir = Path.GetDirectoryName(_filePath)!;
            if (!Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var json = JsonSerializer.Serialize(_entries, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(_filePath, json);
        }
        catch
        {
            // No crítico — se reintenta en la próxima escritura.
        }
    }
}
