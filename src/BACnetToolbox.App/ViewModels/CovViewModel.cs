using System.Collections.ObjectModel;
using System.Globalization;
using System.Windows;
using System.Windows.Threading;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using BACnetToolbox.Project.Model;
using CommunityToolkit.Mvvm.Input;

namespace BACnetToolbox.App.ViewModels;

/// <summary>A row of the COV monitor.</summary>
public sealed partial class CovRow(CovWatch watch, string deviceTitle, string objectTitle) : ObservableObject
{
    public CovWatch Watch { get; } = watch;

    public string Device { get; } = deviceTitle;

    public string Object { get; } = objectTitle;

    [ObservableProperty]
    private string _value = "…";

    [ObservableProperty]
    private string _flags = "";

    [ObservableProperty]
    private string _lastUpdate = "—";

    [ObservableProperty]
    private int _notifications;

    [ObservableProperty]
    private int _renewals;

    [ObservableProperty]
    private string _state = "waiting for the first notification";

    public void Refresh(DateTime nowUtc)
    {
        Notifications = Watch.Notifications;
        Renewals = Watch.Renewals;
        LastUpdate = Watch.LastNotificationUtc is { } t ? t.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture) : "—";
        State = Watch.Error is { } e ? "renewal failed: " + e
            : Watch.LooksSilent(nowUtc) ? (Watch.LastNotificationUtc is null ? "no notification since subscribing" : "no notification for a whole lifetime")
            : Watch.LastNotificationUtc is null ? "waiting for the first notification" : "ok";
        var watched = Watch.Property?.Property ?? PropertyIdentifier.PresentValue;
        foreach (var v in Watch.Values)
        {
            switch (v.Property)
            {
                case var p when p == watched:
                    Value = string.Join(" ", v.Value.Select(x => BacnetText.FormatValue(Watch.Object, v.Property, x)));
                    if (watched == PropertyIdentifier.StatusFlags && v.Value is [BacnetValue.BitStringValue own])
                    {
                        Flags = StatusFlagsText(own.Value);
                    }

                    break;
                case PropertyIdentifier.StatusFlags when v.Value is [BacnetValue.BitStringValue bits]:
                    Flags = StatusFlagsText(bits.Value);
                    break;
            }
        }
    }

    private static string StatusFlagsText(BacnetBitString bits)
    {
        string[] names = ["in-alarm", "fault", "overridden", "out-of-service"];
        var set = names.Where((_, i) => i < bits.Count && bits[i]).ToList();
        return set.Count == 0 ? "normal" : string.Join(", ", set);
    }
}

/// <summary>COV monitor: live values of subscribed objects, with renewal and a missing-notification check.</summary>
public sealed partial class CovViewModel : ObservableObject
{
    private readonly MainViewModel _main;
    private readonly DispatcherTimer _timer;

    public CovViewModel(MainViewModel main)
    {
        _main = main;
        _timer = new DispatcherTimer(TimeSpan.FromSeconds(1), DispatcherPriority.Background, (_, _) => RefreshAll(), Dispatcher.CurrentDispatcher);
        _timer.Start();
    }

    public ObservableCollection<CovRow> Rows { get; } = [];

    public IReadOnlyList<string> Lifetimes { get; } = ["60", "300", "900", "3600", "0 (indefinite)"];

    [ObservableProperty]
    private string _lifetime = "300";

    [ObservableProperty]
    private bool _confirmed;

    /// <summary>Max_Notification_Delay for several properties watched together (empty: at once).</summary>
    [ObservableProperty]
    private string _maxDelay = "";

    /// <summary>COV increment for property watches of REAL values (empty: the device's own rule).</summary>
    [ObservableProperty]
    private string _increment = "";

    [ObservableProperty]
    private CovRow? _selectedRow;

    /// <summary>Watch an object (SubscribeCOV) or, with <paramref name="property"/>, one property (SubscribeCOVProperty).</summary>
    public Task SubscribeAsync(DeviceNode device, ObjectIdentifier obj, PropertyIdentifier? property = null) => _main.RunAsync($"Subscribe COV {obj}", async () =>
    {
        var lifetime = uint.Parse(Lifetime.Split(' ')[0], CultureInfo.InvariantCulture);
        float? increment = property is null || Increment.Trim().Length == 0 ? null : float.Parse(Increment.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture);
        var watch = property is { } p
            ? await _main.ConnectedMonitor.SubscribePropertyAsync(device.Address, device.Id, obj, new PropertyReference(p), increment, lifetime, Confirmed)
            : await _main.ConnectedMonitor.SubscribeAsync(device.Address, device.Id, obj, lifetime, Confirmed);
        var name = _main.Properties.Rows.FirstOrDefault(r => r.Property == PropertyIdentifier.ObjectName)?.Value;
        var row = new CovRow(watch, device.Title, Title(name is { Length: > 0 } ? $"{name} ({obj})" : obj.ToString(), watch));
        Rows.Add(row);
        row.Refresh(DateTime.UtcNow);
        _main.SelectedTab = 1;
        _main.Write($"Subscribed to {(property is null ? "COV" : "COV of a property (SubscribeCOVProperty)")}: {watch.Describe()} on device {device.Device.Instance} (process {watch.ProcessId}, lifetime {(lifetime == 0 ? "indefinite" : lifetime + " s")}, {(Confirmed ? "confirmed" : "unconfirmed")}{(increment is { } i ? $", increment {i}" : "")}).");
    });

    /// <summary>Watch several properties of one object in one SubscribeCOVPropertyMultiple subscription [135 §13.16].</summary>
    public Task SubscribeMultipleAsync(DeviceNode device, ObjectIdentifier obj, IReadOnlyList<PropertyIdentifier> properties) => _main.RunAsync($"Subscribe COV {obj} ({properties.Count} properties)", async () =>
    {
        var lifetime = uint.Parse(Lifetime.Split(' ')[0], CultureInfo.InvariantCulture);
        float? increment = Increment.Trim().Length == 0 ? null : float.Parse(Increment.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture);
        uint? delay = MaxDelay.Trim().Length == 0 ? null : uint.Parse(MaxDelay.Trim(), CultureInfo.InvariantCulture);
        var spec = new CovSubscriptionSpecification(obj, [.. properties.Select(p => new CovReference(new PropertyReference(p), increment, false))]);
        var watches = await _main.ConnectedMonitor.SubscribeMultipleAsync(device.Address, device.Id, [spec], delay, lifetime, Confirmed);
        var name = _main.Properties.Rows.FirstOrDefault(r => r.Property == PropertyIdentifier.ObjectName)?.Value;
        foreach (var watch in watches)
        {
            var row = new CovRow(watch, device.Title, Title(name is { Length: > 0 } ? $"{name} ({obj})" : obj.ToString(), watch));
            Rows.Add(row);
            row.Refresh(DateTime.UtcNow);
        }

        _main.SelectedTab = 1;
        _main.Write($"Subscribed to {watches.Count} properties of {obj} together (SubscribeCOVPropertyMultiple) on device {device.Device.Instance} (process {watches[0].ProcessId}, lifetime {(lifetime == 0 ? "indefinite" : lifetime + " s")}, "
            + $"{(Confirmed ? "confirmed" : "unconfirmed")}{(delay is { } d ? $", max delay {d} s" : "")}{(increment is { } i ? $", increment {i}" : "")}): {string.Join(", ", properties.Select(p => BacnetNames.Of(p)))}.");
    });

    /// <summary>The object's title, plus the watched property.</summary>
    private static string Title(string obj, CovWatch watch) =>
        watch.Property is { } p ? $"{obj} · {BacnetNames.Of(p.Property)}{(p.ArrayIndex is { } i ? $"[{i}]" : "")}" : obj;

    public void OnUpdate(CovUpdate update) => Application.Current?.Dispatcher.BeginInvoke(() =>
        Rows.FirstOrDefault(r => r.Watch == update.Watch)?.Refresh(DateTime.UtcNow));

    private void RefreshAll()
    {
        var now = DateTime.UtcNow;
        foreach (var r in Rows)
        {
            r.Refresh(now);
        }
    }

    [RelayCommand]
    private Task UnsubscribeAsync()
    {
        if (SelectedRow is not { } row)
        {
            return Task.CompletedTask;
        }

        return _main.RunAsync($"Unsubscribe {row.Object}", async () =>
        {
            Rows.Remove(row);
            await _main.ConnectedMonitor.UnsubscribeAsync(row.Watch);
            _main.Write($"Cancelled the COV subscription for {row.Object}.");
        });
    }

    public void Clear() => Rows.Clear();

    /// <summary>Objects from an opened project, subscribed again when the user asks (never on their own).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(RestoreText))]
    [NotifyCanExecuteChangedFor(nameof(RestoreWatchCommand))]
    private List<WatchItem> _pendingWatch = [];

    public string RestoreText => $"Watch saved objects ({PendingWatch.Count})";

    public void ConnectionChanged() => RestoreWatchCommand.NotifyCanExecuteChanged();

    private bool CanRestore() => _main.IsConnected && PendingWatch.Count > 0;

    [RelayCommand(CanExecute = nameof(CanRestore))]
    private Task RestoreWatchAsync() => _main.RunAsync("Watch saved objects", async () =>
    {
        var left = new List<WatchItem>();
        var done = 0;
        foreach (var item in PendingWatch)
        {
            if (_main.FindDevice(item.Device) is not { } device)
            {
                _main.Write($"Watch list: device {item.Device} is not in the network map; Discover, then try again.");
                left.Add(item);
                continue;
            }

            try
            {
                var obj = BacnetParse.ParseObject(item.Object);
                var watch = item.Property.Length > 0
                    ? await _main.ConnectedMonitor.SubscribePropertyAsync(device.Address, device.Id, obj, new PropertyReference(BacnetParse.ParseProperty(item.Property), item.Index), item.Increment, item.Lifetime, item.Confirmed)
                    : await _main.ConnectedMonitor.SubscribeAsync(device.Address, device.Id, obj, item.Lifetime, item.Confirmed);
                var row = new CovRow(watch, device.Title, item.Name.Length > 0 ? item.Name : Title(obj.ToString(), watch));
                Rows.Add(row);
                row.Refresh(DateTime.UtcNow);
                done++;
            }
            catch (Exception ex) when (ex is TimeoutException or FormatException or Engine.Application.BacnetServiceException)
            {
                _main.Write($"Watch list: {item.Object} on device {item.Device}: {ex.Message}");
                left.Add(item);
            }
        }

        PendingWatch = left;
        _main.SelectedTab = 1;
        _main.Write($"Watch list: subscribed to {done} object(s)" + (left.Count > 0 ? $"; {left.Count} left to retry." : "."));
    });
}
