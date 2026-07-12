using System.Collections.Concurrent;
using System.Drawing;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using NetGuard.Core.Discovery;

namespace NetGuard.App.Helpers;

public static class IconConverter
{
    private static readonly ConcurrentDictionary<string, BitmapSource?> Cache = new();

    public static BitmapSource? ToBitmapSource(this Icon? icon)
    {
        if (icon == null)
        {
            return null;
        }

        return Imaging.CreateBitmapSourceFromHIcon(
            icon.Handle,
            Int32Rect.Empty,
            BitmapSizeOptions.FromEmptyOptions());
    }

    public static BitmapSource? GetIconForExecutable(string? executablePath)
    {
        if (string.IsNullOrEmpty(executablePath))
        {
            return null;
        }

        if (Cache.TryGetValue(executablePath, out var cached))
        {
            return cached;
        }

        var icon = IconExtractor.GetIcon(executablePath);
        var source = icon.ToBitmapSource();
        icon?.Dispose();

        Cache[executablePath] = source;
        return source;
    }
}
