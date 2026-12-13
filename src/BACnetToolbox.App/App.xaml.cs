using System.Windows;
using System.Windows.Threading;
using BACnetToolbox.App.ViewModels;

namespace BACnetToolbox.App;

/// <summary>BACnet Tool Box desktop app.</summary>
public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += OnUnhandled;

        // A fire-and-forget task that failed must not take the app down when it is collected; log it instead.
        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            args.SetObserved();
            Model?.Write($"Background task failed: {args.Exception.GetBaseException()}");
        };
    }

    private static MainViewModel? Model => Current?.MainWindow?.DataContext as MainViewModel;

    /// <summary>
    /// Last resort for an exception no command caught: keep the app (and any capture, simulator or subscription it
    /// is running) alive, log the details and tell the user once.
    /// </summary>
    private void OnUnhandled(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        e.Handled = true;
        var model = Model;
        model?.Write($"Unexpected error: {e.Exception}");
        if (model is not null)
        {
            model.Status = $"Unexpected error ({e.Exception.GetType().Name}): {e.Exception.Message} The app keeps running; details are in the log.";
        }

        var text = $"Something went wrong, but the app keeps running.\n\n{e.Exception.Message}\n\nThe details are in the log at the bottom of the window.";
        _ = MainWindow is { IsLoaded: true } owner
            ? MessageBox.Show(owner, text, "BACnet Tool Box", MessageBoxButton.OK, MessageBoxImage.Error)
            : MessageBox.Show(text, "BACnet Tool Box", MessageBoxButton.OK, MessageBoxImage.Error);
    }
}
