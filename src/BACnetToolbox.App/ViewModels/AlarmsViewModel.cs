using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BACnetToolbox.App.ViewModels;

/// <summary>One object with an active or unacknowledged event.</summary>
public sealed record AlarmRow(ObjectIdentifier Id, EventState State, string NotifyType, string Since, string Priority, string Acked, BacnetTimeStamp[] TimeStamps, string Source, int? FirstUnacked)
{
    public string Object => Id.ToString();

    public string StateText => BacnetNames.Of(State);

    public bool Unacknowledged => Acked != "acknowledged";
}

/// <summary>
/// The alarms tab: the selected device's active and unacknowledged events (GetEventInformation, or GetAlarmSummary
/// when the device has only that), acknowledging one (AcknowledgeAlarm, always asks first), and listening for event
/// notifications. Listening can add this PC to a Notification Class's Recipient_List (asks first); the entry is
/// removed again when listening stops, on disconnect and when the window closes.
/// </summary>
public sealed partial class AlarmsViewModel : ObservableObject, IDisposable
{
    private static readonly string[] Transitions = ["to-offnormal", "to-fault", "to-normal"];
    private readonly MainViewModel _main;
    private bool _following;
    private (BacnetClient Client, BacnetAddress Device, ObjectIdentifier Nc, Destination Entry)? _enrolled;
    private bool _refreshQueued;

    public AlarmsViewModel(MainViewModel main) => _main = main;

    public ObservableCollection<AlarmRow> Events { get; } = [];

    public ObservableCollection<ObjectIdentifier> NotificationClasses { get; } = [];

    public ObservableCollection<string> Recipients { get; } = [];

    public ObservableCollection<string> Notifications { get; } = [];

    /// <summary>Every object enrolled for event reporting, in any state (GetEnrollmentSummary).</summary>
    public ObservableCollection<string> Enrollments { get; } = [];

    [ObservableProperty]
    private string _deviceText = "Select a device in the network map (Connect, Discover, then click a device).";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(AcknowledgeCommand))]
    private AlarmRow? _selectedEvent;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartListeningCommand))]
    private ObjectIdentifier? _selectedClass;

    [ObservableProperty]
    private string _ackSource = Environment.UserName;

    [ObservableProperty]
    private bool _confirmedNotifications;

    [ObservableProperty]
    private bool _refreshOnNotification = true;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartListeningCommand), nameof(StopListeningCommand))]
    private bool _isListening;

    [ObservableProperty]
    private string _listenText = "Not listening.";

    [ObservableProperty]
    private string _status = "Refresh to read the device's active and unacknowledged events.";

    /// <summary>The network map's selection changed.</summary>
    public void DeviceChanged(DeviceNode? node)
    {
        var text = node is null
            ? "Select a device in the network map (Connect, Discover, then click a device)."
            : $"Device {node.Device.Instance}{(node.Name is { } n ? " " + n : "")} at {node.Device.Address}";
        if (text != DeviceText)
        {
            DeviceText = text;
            Events.Clear();
            NotificationClasses.Clear();
            Recipients.Clear();
            Enrollments.Clear();
        }
    }

    private (BacnetClient Client, DeviceNode Device) Target()
    {
        var client = _main.Client ?? throw new InvalidOperationException("Connect first.");
        var node = _main.CurrentDevice ?? throw new InvalidOperationException("Select a device in the network map first.");
        return (client, node);
    }

    [RelayCommand]
    private Task Refresh() => _main.RunAsync("Read alarms", LoadAsync);

    private async Task LoadAsync()
    {
        var (client, node) = Target();
        var alarms = new DeviceAlarms(client);
        var keep = SelectedEvent?.Id;
        List<AlarmRow> rows;
        string source;
        try
        {
            rows = [.. (await alarms.EventsAsync(node.Address)).Select(Row)];
            source = "GetEventInformation";
        }
        catch (BacnetServiceException ex) when (ex.RejectReason is not null || ex.AbortReason is not null)
        {
            // Rejected or aborted: an older device may have only GetAlarmSummary.
            rows = [.. (await alarms.AlarmSummaryAsync(node.Address)).Select(a =>
                new AlarmRow(a.ObjectId, a.AlarmState, "alarm", "", "", Acked(a.AcknowledgedTransitions), [], "GetAlarmSummary", FirstUnacked(a.AcknowledgedTransitions)))];
            source = "GetAlarmSummary (no GetEventInformation)";
        }

        Events.Clear();
        foreach (var r in rows)
        {
            Events.Add(r);
        }

        SelectedEvent = Events.FirstOrDefault(r => r.Id == keep) ?? Events.FirstOrDefault(r => r.Unacknowledged) ?? Events.FirstOrDefault();

        // The Notification Class objects, for listening, and the selected one's recipients.
        if (NotificationClasses.Count == 0)
        {
            var objects = await client.ReadArrayAsync(node.Address, node.Id, PropertyIdentifier.ObjectList);
            foreach (var id in objects.OfType<BacnetValue.ObjectIdValue>().Select(v => v.Value).Where(i => i.Type == ObjectType.NotificationClass))
            {
                NotificationClasses.Add(id);
            }

            SelectedClass ??= NotificationClasses.FirstOrDefault();
        }

        await LoadRecipientsAsync(alarms, node.Address);
        await LoadEnrollmentsAsync(alarms, node.Address);
        var open = rows.Count(r => r.Unacknowledged);
        Status = $"{rows.Count} object(s) with an active or unacknowledged event, {open} unacknowledged ({source}, {DateTime.Now:HH:mm:ss}).";
    }

    private async Task LoadRecipientsAsync(DeviceAlarms alarms, BacnetAddress device)
    {
        Recipients.Clear();
        if (SelectedClass is not { } nc)
        {
            return;
        }

        try
        {
            var me = alarms.Me;
            foreach (var d in await alarms.RecipientsAsync(device, nc))
            {
                var who = d.Recipient.Device is { } dev ? dev.ToString() : $"{d.Recipient.Network}:{Convert.ToHexString(d.Recipient.Mac ?? [])}";
                var mine = d.Recipient.Device is null && d.Recipient.Network == me.Network && (d.Recipient.Mac ?? []).AsSpan().SequenceEqual(me.Mac ?? []) ? "  (this PC)" : "";
                Recipients.Add($"{who} process {d.ProcessId} {(d.IssueConfirmedNotifications ? "confirmed" : "unconfirmed")}, transitions {Bits(d.Transitions)}, days {Bits(d.ValidDays)} {d.FromTime}–{d.ToTime}{mine}");
            }

            if (Recipients.Count == 0)
            {
                Recipients.Add($"(nobody: {nc}'s Recipient_List is empty)");
            }
        }
        catch (BacnetServiceException ex)
        {
            Recipients.Add($"Recipient_List of {nc}: {ex.Message}");
        }
    }

    /// <summary>
    /// GetEnrollmentSummary [135 §13.11]: all enrolled objects, then (with the enrollment filter) those whose
    /// Notification Class sends to this PC's listening process.
    /// </summary>
    private async Task LoadEnrollmentsAsync(DeviceAlarms alarms, BacnetAddress device)
    {
        Enrollments.Clear();
        try
        {
            var all = await alarms.EnrollmentsAsync(device, new GetEnrollmentSummaryRequest(AcknowledgmentFilter.All));
            var mine = (await alarms.EnrollmentsAsync(device, new GetEnrollmentSummaryRequest(AcknowledgmentFilter.All, new RecipientProcess(alarms.Me, (uint)Environment.ProcessId))))
                .Select(e => e.ObjectId).ToHashSet();
            foreach (var e in all)
            {
                Enrollments.Add($"{e.ObjectId,-20} {BacnetNames.Of(e.EventType),-15} {BacnetNames.Of(e.EventState),-10} priority {e.Priority,-3} class {e.NotificationClass?.ToString(CultureInfo.InvariantCulture) ?? "-"}{(mine.Contains(e.ObjectId) ? "  → this PC" : "")}");
            }

            if (Enrollments.Count == 0)
            {
                Enrollments.Add("(no objects enrolled for event reporting)");
            }
        }
        catch (BacnetServiceException ex)
        {
            Enrollments.Add($"GetEnrollmentSummary: {ex.Message}");
        }
    }

    private static string Bits(BacnetBitString b) => string.Concat(Enumerable.Range(0, b.Count).Select(i => b[i] ? '1' : '0'));

    private static AlarmRow Row(EventSummary e)
    {
        var index = DeviceAlarms.TransitionIndex(e.EventState);
        return new AlarmRow(e.ObjectId, e.EventState, BacnetNames.Of(e.NotifyType), e.EventTimeStamps[index].ToString(), e.EventPriorities[index].ToString(CultureInfo.InvariantCulture),
            Acked(e.AcknowledgedTransitions), [.. e.EventTimeStamps], "GetEventInformation", FirstUnacked(e.AcknowledgedTransitions));
    }

    private static int? FirstUnacked(BacnetBitString bits) => Enumerable.Range(0, 3).Where(i => i < bits.Count && !bits[i]).Select(i => (int?)i).FirstOrDefault();

    private static string Acked(BacnetBitString bits) =>
        string.Join(", ", Enumerable.Range(0, 3).Where(i => i < bits.Count && !bits[i]).Select(i => Transitions[i])) is { Length: > 0 } open ? $"unacknowledged: {open}" : "acknowledged";

    private bool CanAcknowledge() => SelectedEvent is { FirstUnacked: not null, TimeStamps.Length: 3 };

    [RelayCommand(CanExecute = nameof(CanAcknowledge))]
    private async Task Acknowledge()
    {
        var row = SelectedEvent!;
        // The transition waiting for acknowledgement, which need not be the present state (an alarm that has
        // already returned to normal still wants its to-offnormal acknowledged).
        var index = row.FirstUnacked!.Value;
        var state = DeviceAlarms.TransitionIndex(row.State) == index ? row.State : index switch { 0 => EventState.Offnormal, 1 => EventState.Fault, _ => EventState.Normal };
        var source = AckSource.Trim().Length > 0 ? AckSource.Trim() : Environment.UserName;
        if (!_main.Confirm($"Acknowledge the {Transitions[index]} transition of {row.Object} (at {row.TimeStamps[index]}; now {row.StateText}) on {DeviceText} as \"{source}\"?\n\nThe device records the acknowledgement and tells its other recipients."))
        {
            return;
        }

        await _main.RunAsync($"Acknowledge {row.Object}", async () =>
        {
            var (client, node) = Target();
            try
            {
                await new DeviceAlarms(client).AcknowledgeAsync(node.Address, row.Id, state, row.TimeStamps[index], source);
            }
            catch (BacnetServiceException ex) when (ex.BasicError?.Code == ErrorCode.InvalidTimeStamp)
            {
                // The object made a newer transition since the list was read: show the new one to acknowledge.
                await LoadAsync();
                Status = $"{row.Object} has made a newer {Transitions[index]} transition since the list was read (the device refused the old time stamp). The list is refreshed; acknowledge again if you still want to.";
                _main.Write($"Acknowledge {row.Object}: refused, newer transition; refreshed.");
                return;
            }

            _main.Write($"Acknowledged {row.Object} {Transitions[index]} ({row.TimeStamps[index]}) as \"{source}\".");
            await LoadAsync();
        });
    }

    private bool CanStart() => !IsListening;

    [RelayCommand(CanExecute = nameof(CanStart))]
    private async Task StartListening()
    {
        var nc = SelectedClass;
        await _main.RunAsync("Listen for events", async () =>
        {
            var client = _main.Client ?? throw new InvalidOperationException("Connect first.");
            var alarms = new DeviceAlarms(client);
            if (nc is { } ncId)
            {
                var (_, node) = Target();
                var entry = DeviceAlarms.Everything(alarms.Me, (uint)Environment.ProcessId, ConfirmedNotifications);
                if (!_main.Confirm($"Add this PC ({alarms.Me}, process {entry.ProcessId}, {(ConfirmedNotifications ? "confirmed" : "unconfirmed")} notifications) to {ncId}'s Recipient_List on {DeviceText}?\n\nThe entry is removed again when you stop listening or disconnect. If this program ends without that, the entry stays on the device."))
                {
                    return;
                }

                Attach();
                await alarms.EnrolAsync(node.Address, ncId, entry);
                _enrolled = (client, node.Address, ncId, entry);
                ListenText = $"Listening; this PC is in {ncId}'s Recipient_List on device {node.Device.Instance}.";
                _main.Write($"Added {alarms.Me} (process {entry.ProcessId}) to {ncId}'s Recipient_List on device {node.Device.Instance}.");
                await LoadRecipientsAsync(alarms, node.Address);
            }
            else
            {
                Attach();
                ListenText = "Listening for notifications sent to this PC or broadcast (not enrolled in any Recipient_List).";
            }
        });
    }

    private void Attach()
    {
        // The session's own listener hears (and acknowledges) notifications while connected; this only follows it.
        Follow(false);
        Follow(true);
        IsListening = true;
    }

    [RelayCommand(CanExecute = nameof(IsListening))]
    private Task StopListening() => _main.RunAsync("Stop listening", StopAsync);

    /// <summary>Stop listening and take this PC out of the Recipient_List. Called on disconnect too, before the client goes.</summary>
    public async Task StopAsync()
    {
        Follow(false);
        IsListening = false;
        ListenText = "Not listening.";
        if (_enrolled is { } e)
        {
            _enrolled = null;
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            try
            {
                var removed = await new DeviceAlarms(e.Client).UnenrolAsync(e.Device, e.Nc, e.Entry, cleanup.Token);
                _main.Write($"Removed {removed} Recipient_List entr{(removed == 1 ? "y" : "ies")} from {e.Nc}.");
            }
            catch (Exception ex) when (ex is BacnetServiceException or TimeoutException or OperationCanceledException or InvalidDataException)
            {
                _main.Write($"Could not remove this PC from {e.Nc}'s Recipient_List: {ex.Message}. Remove the entry by hand (process {e.Entry.ProcessId}).");
            }

            if (_main.Client == e.Client && _main.CurrentDevice?.Address == e.Device)
            {
                await LoadRecipientsAsync(new DeviceAlarms(e.Client), e.Device);
            }
        }
    }

    /// <summary>Detach the listener (the Recipient_List entry is removed by <see cref="StopAsync"/> on disconnect).</summary>
    public void Dispose() => Follow(false);

    private void Follow(bool on)
    {
        if (on && !_following)
        {
            _main.Session.EventHeard += OnReceived;
        }
        else if (!on && _following)
        {
            _main.Session.EventHeard -= OnReceived;
        }

        _following = on;
    }

    private void OnReceived(EventReceived r)
    {
        var text = Describe(r);
        System.Windows.Application.Current?.Dispatcher.BeginInvoke(() =>
        {
            Notifications.Insert(0, text);
            while (Notifications.Count > 500)
            {
                Notifications.RemoveAt(Notifications.Count - 1);
            }

            // Keep the grid current: one refresh at a time, from the device the notification came from.
            if (RefreshOnNotification && !_refreshQueued && _main.CurrentDevice is { } node && node.Id == r.Notification.InitiatingDevice)
            {
                _refreshQueued = true;
                _ = RefreshAfterAsync();
            }
        });
    }

    private async Task RefreshAfterAsync()
    {
        try
        {
            await Task.Delay(300);
            await _main.RunAsync("Read alarms", LoadAsync);
        }
        finally
        {
            _refreshQueued = false;
        }
    }

    /// <summary>A notification as one line.</summary>
    public static string Describe(EventReceived r)
    {
        var n = r.Notification;
        var values = n.EventValues is { } v && NotificationParameters.Decode(v).Value is { } typed ? typed switch
        {
            NotificationParameters.OutOfRange o => $"  value {o.ExceedingValue:0.##}, limit {o.ExceededLimit:0.##}, deadband {o.Deadband:0.##}",
            NotificationParameters.ChangeOfState s => $"  new state {(s.NewState is BacnetValue.ContextValue { Content: [var b] } ? b : s.NewState)}",
            NotificationParameters.ChangeOfReliability c => $"  reliability {BacnetNames.Of((Reliability)c.Reliability)}",
            NotificationParameters.FloatingLimit f => $"  value {f.ReferenceValue:0.##}, setpoint {f.SetpointValue:0.##}, error limit {f.ErrorLimit:0.##}",
            NotificationParameters.ChangeOfValue c => c.ChangedBits is { } bits ? $"  new bits {bits}" : $"  new value {c.ChangedValue:0.##}",
            NotificationParameters.ChangeOfBitstring b => $"  bits {b.ReferencedBitstring}",
            _ => $"  {typed.EventType}",
        } : "";
        var change = n.NotifyType == Protocol.NotifyType.AckNotification
            ? $"acknowledged {BacnetNames.Of(n.ToState)}"
            : $"{(n.FromState is { } from ? BacnetNames.Of(from) + " → " : "")}{BacnetNames.Of(n.ToState)}";
        return $"{r.ReceivedUtc.ToLocalTime():HH:mm:ss}  {n.InitiatingDevice} {n.EventObject}  {change}  [{BacnetNames.Of(n.NotifyType)}, priority {n.Priority}{(n.AckRequired == true ? ", ack required" : "")}, {(r.Confirmed ? "confirmed" : "unconfirmed")}]{values}"
            + (n.MessageText is { } text ? $"  \"{text.Value}\"" : "");
    }
}
