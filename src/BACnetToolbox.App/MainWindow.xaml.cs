using System.Windows;
using BACnetToolbox.App.ViewModels;
using Microsoft.Win32;

namespace BACnetToolbox.App;

/// <summary>Main window: wires the view model to dialogs, the tree selection and the trend chart.</summary>
public partial class MainWindow : Window
{
    private bool _closing;

    public MainWindow()
    {
        InitializeComponent();
        FieldLabels.Apply(this);
        Model.Ask = text => MessageBox.Show(this, text, "BACnet Tool Box", MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes;
        Model.ConfirmDialog = (title, text, warning) => MessageBox.Show(this, text, title, MessageBoxButton.OKCancel, warning ? MessageBoxImage.Warning : MessageBoxImage.Question) == MessageBoxResult.OK;
        Model.Trend.PickSaveFile = name =>
        {
            var dialog = new SaveFileDialog { FileName = name, Filter = "CSV files (*.csv)|*.csv|All files (*.*)|*.*", DefaultExt = ".csv" };
            return dialog.ShowDialog(this) == true ? dialog.FileName : null;
        };
        Model.Audit.PickSaveFile = Model.Trend.PickSaveFile;
        Model.Trend.PointsChanged += ShowTrend;
        Model.Sc.GetPassword = () => ScPassword.Password;
        Model.Sc.PickOpenFile = (title, filter) =>
        {
            var dialog = new OpenFileDialog { Title = title, Filter = filter };
            return dialog.ShowDialog(this) == true ? dialog.FileName : null;
        };
        Model.Simulator.PickOpenFile = Model.Sc.PickOpenFile;
        Model.Analyzer.PickOpenFile = Model.Sc.PickOpenFile;
        Model.Analyzer.PickSaveFile = name =>
        {
            var dialog = new SaveFileDialog { FileName = name, Filter = "PCAPNG captures (*.pcapng)|*.pcapng|All files (*.*)|*.*", DefaultExt = ".pcapng" };
            return dialog.ShowDialog(this) == true ? dialog.FileName : null;
        };
        Model.Analyzer.GetApiKey = () => SnifferKey.Password;
        Model.Mstp.PickOpenFile = Model.Sc.PickOpenFile;
        Model.Mstp.PickSaveFile = Model.Analyzer.PickSaveFile;
        Model.Mstp.GetAgentToken = () => AgentToken.Password;
        Model.Testing.PickOpenFile = Model.Sc.PickOpenFile;
        Model.Testing.PickSaveFile = (name, filter) =>
        {
            var dialog = new SaveFileDialog { FileName = name, Filter = filter };
            return dialog.ShowDialog(this) == true ? dialog.FileName : null;
        };
        Model.Testing.GetPassword = () => DccPassword.Password;
        Model.Files.PickOpenFile = Model.Sc.PickOpenFile;
        Model.Files.PickSaveFile = Model.Testing.PickSaveFile;
        Model.Files.GetPassword = () => FilesPassword.Password;
        Model.Analyzer.PickReportFile = Model.Testing.PickSaveFile;
        Model.Mstp.PickReportFile = Model.Testing.PickSaveFile;
        Model.PickOpenProjectFile = Model.Sc.PickOpenFile;
        Model.PickSaveProjectFile = Model.Testing.PickSaveFile;
        Model.RenderMapPng = (map, path) => MapRenderer.SavePng(map, path);
        TrendPlot.Plot.Axes.DateTimeTicksBottom();
        TrendPlot.Refresh();
        Closing += OnClosing;
    }

    private MainViewModel Model => (MainViewModel)DataContext;

    private void OnTreeSelectionChanged(object sender, RoutedPropertyChangedEventArgs<object> e) => Model.SelectedNode = e.NewValue as TreeNode;

    /// <summary>The Properties grid's selected rows, for watching several properties in one subscription.</summary>
    private void OnPropertySelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e) =>
        Model.Properties.SelectedRows = [.. ((System.Windows.Controls.DataGrid)sender).SelectedItems.OfType<ViewModels.PropertyRow>()];

    private void OnScTrafficDoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e) => Model.Sc.DecodeSelectedCommand.Execute(null);

    private void OnIpPacketDoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e) => Model.Analyzer.DecodeSelectedCommand.Execute(null);

    private void OnMstpFrameDoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e) => Model.Mstp.DecodeSelectedCommand.Execute(null);

    private void ShowTrend(IReadOnlyList<(DateTime Time, double Value)> points)
    {
        TrendPlot.Plot.Clear();
        if (points.Count > 0)
        {
            var line = TrendPlot.Plot.Add.Scatter(points.Select(p => p.Time.ToOADate()).ToArray(), points.Select(p => p.Value).ToArray());
            line.MarkerSize = points.Count > 200 ? 0 : 3;
        }

        TrendPlot.Plot.Axes.DateTimeTicksBottom();
        TrendPlot.Plot.Axes.AutoScale();
        TrendPlot.Refresh();
    }

    /// <summary>Ask before closing throws away a running test or project changes. False keeps the window open.</summary>
    private bool MayClose()
    {
        if (Model.Testing.IsRunning
            && MessageBox.Show(this, $"{Model.Testing.RunningWhat} is still running. Closing stops it, and its results are not kept.\n\nClose anyway?",
                "Close BACnet Tool Box?", MessageBoxButton.OKCancel, MessageBoxImage.Warning, MessageBoxResult.Cancel) != MessageBoxResult.OK)
        {
            return false;
        }

        if (!Model.HasUnsavedProject())
        {
            return true;
        }

        var question = Model.ProjectPath.Length > 0
            ? $"Save the changes to {System.IO.Path.GetFileName(Model.ProjectPath)} before closing?"
            : "The network map, watch list and test sequences are not saved in a project.\n\nSave them before closing?";
        return MessageBox.Show(this, question, "Close BACnet Tool Box?", MessageBoxButton.YesNoCancel, MessageBoxImage.Question, MessageBoxResult.Cancel) switch
        {
            MessageBoxResult.Yes => Model.SaveProjectBeforeClosing(),
            MessageBoxResult.No => true,
            _ => false,
        };
    }

    private async void OnClosing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        if (_closing)
        {
            return;
        }

        if (!MayClose())
        {
            e.Cancel = true;
            return;
        }

        // Cancel COV subscriptions and close the port before the window goes.
        e.Cancel = true;
        _closing = true;
        await Model.DisposeAsync();

        // Close again once this Closing event is over: with nothing to shut down the await above finishes at once,
        // and WPF refuses Close() while the window is still closing.
        _ = Dispatcher.BeginInvoke(Close);
    }
}
