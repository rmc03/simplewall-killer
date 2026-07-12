using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using NetGuard.Core.Discovery;

namespace NetGuard.App.Helpers;

public sealed class AppIconConverter : IValueConverter
{
    public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        return IconConverter.GetIconForExecutable(value as string);
    }

    public object? ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        return null;
    }
}
