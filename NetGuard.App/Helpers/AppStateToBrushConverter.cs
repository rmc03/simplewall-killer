using System.Globalization;
using System.Windows.Data;
using NetGuard.Core.Discovery;

namespace NetGuard.App.Helpers;

/// <summary>
/// Converts AppState enum to the corresponding SolidColorBrush resource key name.
/// Used in DataTriggers for row background coloring.
/// </summary>
public sealed class AppStateToBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is AppState state)
        {
            return state switch
            {
                AppState.Blocked => System.Windows.Application.Current.FindResource("AppBlockedBrush"),
                AppState.Protected => System.Windows.Application.Current.FindResource("AppProtectedBrush"),
                _ => System.Windows.Application.Current.FindResource("AppAllowedBrush"),
            };
        }

        return System.Windows.Application.Current.FindResource("AppAllowedBrush");
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
    {
        throw new NotSupportedException();
    }
}
