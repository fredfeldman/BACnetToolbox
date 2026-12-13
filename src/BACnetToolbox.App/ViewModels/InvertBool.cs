using System.Globalization;
using System.Windows.Data;

namespace BACnetToolbox.App.ViewModels;

/// <summary>Inverts a boolean binding (enabled while not connected).</summary>
public sealed class InvertBool : IValueConverter
{
    public static readonly InvertBool Instance = new();

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value is not true;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => value is not true;
}

/// <summary>Visible while the boolean is false.</summary>
public sealed class InvertBoolToVisibility : IValueConverter
{
    public static readonly InvertBoolToVisibility Instance = new();

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value is true ? System.Windows.Visibility.Collapsed : System.Windows.Visibility.Visible;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

/// <summary>Visible when a count is above zero.</summary>
public sealed class CountToVisibility : IValueConverter
{
    public static readonly CountToVisibility Instance = new();

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value is int n && n > 0 ? System.Windows.Visibility.Visible : System.Windows.Visibility.Collapsed;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}
