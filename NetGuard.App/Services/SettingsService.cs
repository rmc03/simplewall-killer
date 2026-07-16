using System.IO;
using System.Text.Json;

namespace NetGuard.App.Services;

public sealed class AppSettings
{
    public double WindowWidth { get; set; } = 1000;
    public double WindowHeight { get; set; } = 600;
    public double WindowLeft { get; set; } = double.NaN;
    public double WindowTop { get; set; } = double.NaN;
    public string Theme { get; set; } = "Dark";
    public bool StartWithWindows { get; set; }

    /// <summary>Migración COM -> WFP ya realizada (Fase C.2). Se ejecuta una sola vez.</summary>
    public bool WfpMigrationDone { get; set; }

    /// <summary>Modo bloqueo por defecto (block-all). Reservado para C.4; off por defecto.</summary>
    public bool DefaultBlockEnabled { get; set; }

    /// <summary>
    /// Dev: false (seguro). Los filtros WFP de la app son dinámicos y se auto-limpian
    /// si el proceso muere. Poner true al finalizar C.4 / release de producción, cuando
    /// el bloqueo por defecto deba sobrevivir a reinicios. Ver TODO-emergencia.md.
    /// </summary>
    public bool PersistentWfpFilters { get; set; }
}

public sealed class SettingsService
{
    private static readonly string FilePath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "NetGuard",
        "settings.json");

    public AppSettings Load()
    {
        try
        {
            if (File.Exists(FilePath))
            {
                var json = File.ReadAllText(FilePath);
                var settings = JsonSerializer.Deserialize<AppSettings>(json);
                if (settings is not null)
                {
                    return settings;
                }
            }
        }
        catch
        {
            // ignore and return defaults
        }

        return new AppSettings();
    }

    public void Save(AppSettings settings)
    {
        try
        {
            var directory = Path.GetDirectoryName(FilePath)!;
            Directory.CreateDirectory(directory);
            var json = JsonSerializer.Serialize(settings, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(FilePath, json);
        }
        catch
        {
            // ignore
        }
    }

    public void SetStartWithWindows(bool enable)
    {
        try
        {
            using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Run", true);
            if (key is null)
            {
                return;
            }

            if (enable)
            {
                var exe = GetExecutablePath();
                if (!string.IsNullOrEmpty(exe))
                {
                    key.SetValue("NetGuard", exe);
                }
            }
            else
            {
                key.DeleteValue("NetGuard", false);
            }
        }
        catch
        {
            // ignore
        }
    }

    private static string GetExecutablePath()
    {
        try
        {
            return System.Diagnostics.Process.GetCurrentProcess().MainModule?.FileName ?? string.Empty;
        }
        catch
        {
            return string.Empty;
        }
    }
}
