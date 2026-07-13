namespace NetGuard.App.Helpers;

public static class ByteSizeFormatter
{
    public static string Format(long bytes, bool perSecond = false)
    {
        string suffix = perSecond ? "/s" : "";

        if (bytes < 1024)
            return $"{bytes} B{suffix}";

        if (bytes < 1024 * 1024)
            return $"{bytes / 1024.0:F1} KB{suffix}";

        if (bytes < 1024L * 1024 * 1024)
            return $"{bytes / (1024.0 * 1024):F1} MB{suffix}";

        return $"{bytes / (1024.0 * 1024 * 1024):F2} GB{suffix}";
    }
}
