using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using NetGuard.Core;
using NetGuard.Core.Discovery;
using NetGuard.App.Services;
using Wpf.Ui.Appearance;
using Wpf.Ui.Controls;
using Application = System.Windows.Application;

namespace NetGuard.App;

public partial class MainWindow : FluentWindow
{
    private readonly MainViewModel? _vm;
    private readonly CollectionViewSource _viewSource = new();
    private readonly SettingsService _settingsService = new();
    private readonly AppSettings _settings;
    private System.Windows.Forms.NotifyIcon? _notifyIcon;
    private bool _forceClose;

    public MainWindow()
    {
        InitializeComponent();

        _settings = _settingsService.Load();

        try
        {
            _vm = new MainViewModel(_settingsService, _settings);
        }
        catch (NetGuardException ex)
        {
            System.Windows.MessageBox.Show(ex.Message, "NetGuard", System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Error);
            Application.Current.Shutdown();
            return;
        }

        DataContext = _vm;

        ApplyTheme(_settings.Theme);
        if (_settings.WindowWidth > 0) { Width = _settings.WindowWidth; }
        if (_settings.WindowHeight > 0) { Height = _settings.WindowHeight; }
        if (!double.IsNaN(_settings.WindowLeft)) { Left = _settings.WindowLeft; }
        if (!double.IsNaN(_settings.WindowTop)) { Top = _settings.WindowTop; }

        StartWithWindowsToggle.IsChecked = _settings.StartWithWindows;
        foreach (var item in ThemeCombo.Items.OfType<System.Windows.Controls.ComboBoxItem>())
        {
            if (string.Equals(item.Tag as string, _settings.Theme, StringComparison.OrdinalIgnoreCase))
            {
                ThemeCombo.SelectedItem = item;
                break;
            }
        }

        _settingsService.SetStartWithWindows(_settings.StartWithWindows);

        _viewSource.Source = _vm.Apps;
        _viewSource.Filter += ViewSource_Filter;
        AppsGrid.ItemsSource = _viewSource.View;

        SetupTray();
    }

    private void ApplyTheme(string theme)
    {
        var appTheme = theme.Equals("Light", StringComparison.OrdinalIgnoreCase) ? ApplicationTheme.Light : ApplicationTheme.Dark;
        ApplicationThemeManager.Apply(appTheme, WindowBackdropType.None, true);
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

    private void StartWithWindowsToggle_StateChanged(object sender, RoutedEventArgs e)
    {
        _settings.StartWithWindows = StartWithWindowsToggle.IsChecked == true;
        _settingsService.SetStartWithWindows(_settings.StartWithWindows);
        _settingsService.Save(_settings);
    }

    private void ThemeCombo_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (ThemeCombo.SelectedItem is not System.Windows.Controls.ComboBoxItem item)
        {
            return;
        }

        var theme = item.Tag as string ?? "Dark";
        _settings.Theme = theme;
        ApplyTheme(theme);
        _settingsService.Save(_settings);
    }

    private void SetupTray()
    {
        var location = GetExecutablePath();
        System.Drawing.Icon? trayIcon = null;
        if (!string.IsNullOrEmpty(location))
        {
            try
            {
                trayIcon = System.Drawing.Icon.ExtractAssociatedIcon(location);
            }
            catch
            {
                trayIcon = null;
            }
        }

        _notifyIcon = new System.Windows.Forms.NotifyIcon
        {
            Text = "NetGuard",
            Icon = trayIcon,
            Visible = true
        };

        var menu = new System.Windows.Forms.ContextMenuStrip();
        var showItem = new System.Windows.Forms.ToolStripMenuItem("Mostrar");
        showItem.Click += (_, _) => ShowWindow();
        var exitItem = new System.Windows.Forms.ToolStripMenuItem("Salir");
        exitItem.Click += (_, _) => ForceExit();
        menu.Items.Add(showItem);
        menu.Items.Add(exitItem);

        _notifyIcon.ContextMenuStrip = menu;
        _notifyIcon.DoubleClick += (_, _) => ShowWindow();
    }

    private void ShowWindow()
    {
        Show();
        WindowState = WindowState.Normal;
        Activate();
    }

    private void ForceExit()
    {
        _forceClose = true;
        Application.Current.Shutdown();
    }

    private void ViewSource_Filter(object sender, FilterEventArgs e)
    {
        if (e.Item is not AppInfo app)
        {
            e.Accepted = false;
            return;
        }

        var text = SearchBox.Text?.Trim().ToLowerInvariant() ?? string.Empty;
        if (string.IsNullOrEmpty(text))
        {
            e.Accepted = true;
            return;
        }

        var name = (app.DisplayName ?? string.Empty).ToLowerInvariant();
        var path = (app.ExecutablePath ?? string.Empty).ToLowerInvariant();
        e.Accepted = name.Contains(text) || path.Contains(text);
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        _viewSource.View?.Refresh();
    }

    private void ToggleSwitch_StateChanged(object sender, RoutedEventArgs e)
    {
        if (sender is ToggleSwitch ts && ts.DataContext is AppInfo app)
        {
            _vm?.SetBlocked(app, ts.IsChecked == true);
        }
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        _settings.WindowWidth = Width;
        _settings.WindowHeight = Height;
        _settings.WindowLeft = Left;
        _settings.WindowTop = Top;
        _settingsService.Save(_settings);

        if (!_forceClose)
        {
            e.Cancel = true;
            Hide();
            return;
        }

        _notifyIcon?.Dispose();
        _vm?.Dispose();
        base.OnClosing(e);
    }
}
