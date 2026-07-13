using System.Globalization;
using System.Windows.Data;

namespace NetGuard.App.Helpers;

/// <summary>
/// IValueConverter for DataGrid columns that formats raw byte counts
/// into human-readable strings (KB, MB, GB).
/// Pass ConverterParameter="persec" for rate columns (B/s, KB/s, etc.).
/// </summary>
public sealed class ByteSizeConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is long bytes)
        {
            bool perSecond = string.Equals(parameter as string, "persec", StringComparison.OrdinalIgnoreCase);
            return ByteSizeFormatter.Format(bytes, perSecond);
        }

        return value?.ToString() ?? "0 B";
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
    {
        throw new NotSupportedException();
    }
}
