using System.Globalization;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Compliance;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Testing;
using BACnetToolbox.Project.Model;
using BACnetToolbox.Project.Reports;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Api;

/// <summary>GET /status.</summary>
public sealed record StatusView(string Product, string Version, string Level, bool Connected, string? Link, DateTime? ConnectedUtc, int Devices, int Jobs, int EventClients);

/// <summary>A local IPv4 network the server could connect on.</summary>
public sealed record NetworkView(string Name, string Address, int PrefixLength, bool HasGateway);

/// <summary>POST /connection. Only B/IP over the API for now; MS/TP and BACnet/SC transmit or need certificates.</summary>
public sealed record ConnectRequest(string? Datalink, string? Interface, int? Port, string? Bbmd);

/// <summary>POST /discover: an instance range (both or neither), how long to listen, and optionally a device address for a directed Who-Is.</summary>
/// <summary>POST /discover: network sends the Who-Is to the devices on that network (65535: every network) behind address, or behind every router.</summary>
public sealed record DiscoverRequest(uint? Low, uint? High, double? Seconds, string? Address, ushort? Network = null);

/// <summary>The result of a discovery job.</summary>
public sealed record DiscoverResult(IReadOnlyList<DeviceView> Devices, IReadOnlyList<RouterView> Routers);

public sealed record RouterView(string Mac, IReadOnlyList<ushort> Networks);

/// <summary>A device from its I-Am.</summary>
public sealed record DeviceView(uint Instance, string Address, ushort? Network, string Mac, ushort VendorId, uint MaxApdu, string Segmentation);

/// <summary>GET /devices/{instance}: the device object's main properties.</summary>
public sealed record DeviceInfoView(DeviceView Device, string? Name, IReadOnlyList<PropertyView> Properties);

public sealed record ObjectView(string Id, string Type, uint Instance, string? Name);

/// <summary>A property's value(s) or the error the device gave for it. A BACnet error here is data, not a failed request.</summary>
public sealed record PropertyView(string Property, uint? ArrayIndex, IReadOnlyList<ApiValue>? Values, BacnetErrorView? Error);

/// <summary>
/// A BACnet value: its application type, the value in JSON where it has a natural form (numbers, booleans, strings,
/// object identifiers as "analog-value,1"), and the text the CLI shows (enumerations by name).
/// </summary>
public sealed record ApiValue(string Type, object? Value, string Text);

/// <summary>A COV notification on the event stream.</summary>
/// <summary>PUT a property. <c>value</c> is a JSON number, string, true/false or null (relinquish), or {"type", "value"}.</summary>
public sealed record WriteRequest(System.Text.Json.JsonElement Value, string? Type, byte? Priority, uint? Index);

public sealed record WriteView(uint Device, string Object, string Property, uint? ArrayIndex, byte? Priority, ApiValue Value);

/// <summary>POST /subscriptions: SubscribeCOV, or SubscribeCOVProperty when <c>property</c> is given.</summary>
public sealed record SubscriptionRequest(uint Device, string Object, string? Property, uint? Index, float? Increment, uint? Lifetime, bool? Confirmed);

public sealed record SubscriptionView(uint Id, uint Device, string Object, string? Property, uint? ArrayIndex, float? Increment, uint Lifetime, bool Confirmed);

/// <summary>DeviceCommunicationControl. Disabling needs minutes, so the device comes back by itself.</summary>
public sealed record DccRequest(string State, ushort? Minutes, string? Password, bool Confirm);

/// <summary>ReinitializeDevice: coldstart, warmstart or activate-changes.</summary>
public sealed record ReinitializeRequest(string State, string? Password, bool Confirm);

public sealed record DoneView(uint Device, string Action);

/// <summary>POST /devices/{instance}/time-sync and POST /time-sync. Time: ISO 8601; without an offset it is the time to send as it stands (local, or UTC with utc), default now.</summary>
public sealed record TimeSyncRequest(string? Time, bool? Utc, ushort? Network = null, bool Confirm = false);

/// <summary>A broadcast that was sent.</summary>
public sealed record SentView(string To, string Action);

/// <summary>POST /who-has: an object identifier or a name, an optional instance range, a directed address.</summary>
public sealed record WhoHasRequest(string? Object, string? Name, uint? Low, uint? High, double? Seconds, string? Address);

/// <summary>One I-Have.</summary>
public sealed record FoundView(uint Device, string Address, string Object, string Name);

/// <summary>POST /devices/{instance}/objects. Values: {"units": "degrees-celsius", "present-value": 21.5} or "units=…; pv=…".</summary>
public sealed record CreateObjectRequest(string? Type, uint? Instance, string? Name, System.Text.Json.JsonElement Values);

/// <summary>POST /devices/{instance}/text-message and POST /text-message. Class: a number or text.</summary>
public sealed record TextMessageApiRequest(string? Message, bool? Urgent, System.Text.Json.JsonElement Class, bool? Confirmed, ushort? Network = null, bool Confirm = false);

/// <summary>POST /who-am-i: how long to listen.</summary>
public sealed record WhoAmIRequest(double? Seconds);

/// <summary>A device without an instance, from its Who-Am-I.</summary>
public sealed record UnconfiguredView(string Address, ushort VendorId, string Model, string Serial);

/// <summary>POST /you-are: the serial number of a device heard by POST /who-am-i, and the instance to give it.</summary>
public sealed record YouAreRequest(string? Serial, uint? Instance, bool Confirm);

/// <summary>The answer to You-Are: whether the device answered I-Am with its new instance.</summary>
public sealed record YouAreView(uint Instance, string Address, bool Answered, string? DeviceAddress);

/// <summary>GET …/properties/{property}/range.</summary>
public sealed record RangeView(string Object, string Property, uint ItemCount, uint? FirstSequence, bool FirstItem, bool LastItem, bool MoreItems, IReadOnlyList<ApiValue> Items);

public sealed record CovView(uint Device, string Object, IReadOnlyList<PropertyView> Values, bool Confirmed, DateTime ReceivedUtc);

/// <summary>POST /decode.</summary>
public sealed record DecodeRequest(string? Hex);

public sealed record DecodeView(bool Complete, IReadOnlyList<DecodeNodeView> Layers);

public sealed record DecodeNodeView(string Layer, string Text, bool IsError, IReadOnlyList<DecodeNodeView> Children);

/// <summary>The connection on the event stream.</summary>
public sealed record ConnectionView(bool Connected, string? Link, string? Reason = null);

/// <summary>Turns engine results into the API's JSON shapes.</summary>
public static class ApiJson
{
    public static DeviceView Device(DiscoveredDevice d) => new(
        d.Instance,
        d.Address.ToString(),
        d.Address.Remote?.Network,
        Convert.ToHexString(d.Address.Remote is { } r ? r.Mac : d.Address.Mac ?? []),
        d.IAm.VendorId,
        d.IAm.MaxApduLengthAccepted,
        BacnetNames.Of(d.IAm.Segmentation));

    public static NetworkView Network(LocalNetworks.Network n) => new(n.Name, n.Address.ToString(), n.PrefixLength, n.HasGateway);

    public static RouterView Router(RouterInfo r) => new(Convert.ToHexString(r.Mac), r.Networks);

    public static ObjectView Object(ObjectIdentifier id, string? name = null) => new(id.ToString(), BacnetNames.Of(id.Type), id.Instance, name);

    public static PropertyView Property(ObjectIdentifier obj, ReadResult r) =>
        new(BacnetNames.Of(r.Property), r.ArrayIndex, r.Value?.Select(v => Value(obj, r.Property, v)).ToList(), r.Error is { } e ? new BacnetErrorView(BacnetNames.Of(e.Class), BacnetNames.Of(e.Code)) : null);

    public static PropertyView Property(ObjectIdentifier obj, PropertyValue v) =>
        new(BacnetNames.Of(v.Property), v.ArrayIndex, [.. v.Value.Select(x => Value(obj, v.Property, x))], null);

    public static CovView Cov(CovUpdate u) => new(u.Watch.DeviceId.Instance, u.Watch.Object.ToString(), [.. u.Values.Select(v => Property(u.Watch.Object, v))], u.Confirmed, u.ReceivedUtc);

    public static ApiValue Value(ObjectIdentifier obj, PropertyIdentifier property, BacnetValue value)
    {
        var text = BacnetText.FormatValue(obj, property, value);
        return value switch
        {
            BacnetValue.NullValue => new("null", null, text),
            BacnetValue.BooleanValue b => new("boolean", b.Value, text),
            BacnetValue.UnsignedValue u => new("unsigned", u.Value, text),
            BacnetValue.SignedValue s => new("signed", s.Value, text),
            BacnetValue.RealValue r => new("real", Number(r.Value), text),
            BacnetValue.DoubleValue d => new("double", Number(d.Value), text),
            BacnetValue.OctetStringValue o => new("octet-string", Convert.ToHexString(o.Value), text),
            BacnetValue.CharacterStringValue c => new("character-string", c.Value.Value, text),
            BacnetValue.BitStringValue => new("bit-string", text, text),
            BacnetValue.EnumeratedValue e => new("enumerated", e.Value, text),
            BacnetValue.DateValue => new("date", text, text),
            BacnetValue.TimeValue => new("time", text, text),
            BacnetValue.ObjectIdValue id => new("object-identifier", id.Value.ToString(), text),
            BacnetValue.ConstructedValue c => new("constructed", c.Items.Select(i => Value(obj, property, i)).ToList(), text),
            BacnetValue.ContextValue c => new("context", Convert.ToHexString(c.Content), text),
            _ => new(value.GetType().Name, null, text),
        };
    }

    /// <summary>JSON has no NaN or infinity: those go as text. A REAL goes as its shortest decimal form (21.5, not 21.5000000001).</summary>
    private static object Number(double value) =>
        double.IsFinite(value) ? value : value.ToString(CultureInfo.InvariantCulture);

    private static object Number(float value) =>
        float.IsFinite(value) ? double.Parse(value.ToString("R", CultureInfo.InvariantCulture), CultureInfo.InvariantCulture) : value.ToString(CultureInfo.InvariantCulture);

    public static DecodeView Decode(FrameDecode d) => new(d.Complete, [.. d.Layers.Select(Node)]);

    private static DecodeNodeView Node(DecodeNode n) => new(n.Layer, n.Text, n.IsError, [.. n.Children.Select(Node)]);
}

/// <summary>
/// POST /devices/{instance}/audit-logs/query. By target (default: changes made to this device, or target), or by source
/// when sourceDevice or sourceAddress is given. Operations: ["write", "create"] or "write, create".
/// </summary>
public sealed record AuditQueryApiRequest(
    string? Log = null,
    uint? Target = null,
    string? Object = null,
    string? Property = null,
    int? Priority = null,
    uint? SourceDevice = null,
    string? SourceAddress = null,
    System.Text.Json.JsonElement Operations = default,
    bool? Successful = null,
    ulong? Start = null,
    int? Count = null);

/// <summary>One audit log record, in the Audit tab's columns.</summary>
public sealed record AuditRecordView(ulong Sequence, string Time, string Operation, string TargetDevice, string Target, string Value, string Previous, string Source, string Result, bool Failed, string Comment, string Text);

/// <summary>The records read; next is the start for the next page, left out when the log was read to its end.</summary>
public sealed record AuditQueryView(string Log, IReadOnlyList<AuditRecordView> Records, bool Complete, ulong? Next);

/// <summary>POST /audit-notifications/listen: how long to listen.</summary>
public sealed record AuditListenRequest(double? Seconds);

/// <summary>An audit notification sent to this PC: the result of a listen job and the data of an "audit" event.</summary>
public sealed record AuditHeardView(DateTime ReceivedUtc, string From, bool Confirmed, string Operation, string TargetDevice, string Target, string Value, string Previous, string Source, string Result, bool Failed, string Comment, string Text);

/// <summary>One transition of an event: whether it is acknowledged and enabled, its time stamp and priority.</summary>
public sealed record TransitionView(string Transition, bool Acknowledged, bool Enabled, string? TimeStamp, uint? Priority);

/// <summary>GET /devices/{instance}/events: an object with an active or unacknowledged event (GetEventInformation).</summary>
public sealed record EventView(string Object, string State, string NotifyType, string? Since, uint? Priority, IReadOnlyList<string> Unacknowledged, IReadOnlyList<TransitionView> Transitions);

/// <summary>GET /devices/{instance}/alarm-summary (GetAlarmSummary).</summary>
public sealed record AlarmSummaryView(string Object, string State, IReadOnlyList<string> Unacknowledged);

/// <summary>
/// POST /devices/{instance}/enrollments: GetEnrollmentSummary's filters, all optional. Acknowledgment: all, acked or
/// not-acked; state: offnormal, fault, normal, active or all; a recipient is a device or an address, with its process.
/// </summary>
public sealed record EnrollmentsRequest(
    string? Acknowledgment = null,
    string? State = null,
    string? EventType = null,
    int? PriorityLow = null,
    int? PriorityHigh = null,
    uint? NotificationClass = null,
    uint? RecipientDevice = null,
    string? RecipientAddress = null,
    uint? Process = null);

/// <summary>An object enrolled for event reporting (GetEnrollmentSummary).</summary>
public sealed record EnrollmentView(string Object, string EventType, string State, byte Priority, uint? NotificationClass);

/// <summary>GET /devices/{instance}/enrollments/{obj}: an Event Enrollment's algorithm and what it monitors.</summary>
public sealed record EnrollmentDetailView(string Object, string? Algorithm, string? Monitors, string State, string Reliability);

/// <summary>An event notification heard by the session: the data of an "event" event.</summary>
public sealed record EventNotificationView(DateTime ReceivedUtc, string From, bool Confirmed, uint Device, string Object, string EventType, string? FromState, string ToState,
    string NotifyType, byte Priority, uint NotificationClass, bool? AckRequired, string TimeStamp, string? Message, uint ProcessId);

/// <summary>POST /devices/{instance}/objects/{obj}/acknowledge: which transition (default the first unacknowledged) and who acknowledges (default the client's name).</summary>
public sealed record AcknowledgeRequest(string? Transition, string? Source);

/// <summary>POST /devices/{instance}/notification-classes/{nc}/recipients: the process id (default this API's) and confirmed notifications.</summary>
public sealed record EnrolRequest(uint? Process, bool? Confirmed);

/// <summary>One Recipient_List entry; thisPc when it sends to this computer.</summary>
public sealed record RecipientView(string Recipient, uint? Device, uint Process, bool Confirmed, IReadOnlyList<string> Transitions, string Days, string From, string To, bool ThisPc);

/// <summary>Entries removed from a Recipient_List.</summary>
public sealed record RemovedView(uint Device, string NotificationClass, int Removed);

/// <summary>A schedule: present value, default, effective period, the value type, the week (Monday first) and the exceptions.</summary>
public sealed record ScheduleView(string Object, ApiValue? PresentValue, ApiValue? Default, PeriodView? EffectivePeriod, string ValueType, IReadOnlyList<DayView>? Weekly, IReadOnlyList<ExceptionView>? Exceptions);

public sealed record PeriodView(string From, string To);

public sealed record DayView(string Day, IReadOnlyList<TimeValueView> Entries);

public sealed record TimeValueView(string Time, ApiValue Value);

/// <summary>An exception: when (a date, a range, a week-n-day pattern or a calendar), its priority and its times.</summary>
public sealed record ExceptionView(string? Date, string? From, string? To, WeekNDayView? WeekNDay, string? Calendar, int Priority, IReadOnlyList<TimeValueView> Entries, string When);

/// <summary>Month (13 odd, 14 even, 255 any), week of the month (1–5, 6 the last 7 days, 255 any), day (1 Monday … 7, 255 any).</summary>
public sealed record WeekNDayView(int Month, int Week, int Day);

/// <summary>One Date_List entry: a date, a range or a week-n-day pattern; text as BACnet writes it.</summary>
public sealed record DateEntryView(string? Date, string? From, string? To, WeekNDayView? WeekNDay, string Text);

public sealed record CalendarView(string Object, bool? PresentValue, IReadOnlyList<DateEntryView> Dates);

/// <summary>Trend log records, oldest first.</summary>
public sealed record TrendView(string Object, int Count, IReadOnlyList<TrendRecordView> Records);

/// <summary>One record: sequence number (when the device gives one), the device's time stamp, the kind of datum, the value, flags (in alarm, fault, overridden, out of service).</summary>
public sealed record TrendRecordView(ulong? Sequence, string Time, string Kind, ApiValue? Value, string Text, string? StatusFlags);

/// <summary>A time and value to write; value is JSON null (relinquish), a number, true/false, text or the API's {type, value, text}.</summary>
public sealed record TimeValueInput(string? Time, System.Text.Json.JsonElement Value);

public sealed record DayInput(string? Day, IReadOnlyList<TimeValueInput>? Entries);

/// <summary>PUT …/schedules/{obj}/weekly: 7 days, Monday first (the shape GET returns); valueType overrides the schedule's own.</summary>
public sealed record WeeklyRequest(IReadOnlyList<DayInput>? Weekly, string? ValueType);

public sealed record ExceptionInput(string? Date, string? From, string? To, WeekNDayView? WeekNDay, string? Calendar, int? Priority, IReadOnlyList<TimeValueInput>? Entries);

/// <summary>PUT …/schedules/{obj}/exceptions: the whole Exception_Schedule (the shape GET returns).</summary>
public sealed record ExceptionsRequest(IReadOnlyList<ExceptionInput>? Exceptions, string? ValueType);

public sealed record DateInput(string? Date, string? From, string? To, WeekNDayView? WeekNDay);

/// <summary>PUT …/calendars/{obj}/dates: the whole Date_List (the shape GET returns).</summary>
public sealed record DatesRequest(IReadOnlyList<DateInput>? Dates);

/// <summary>A device's File objects; backupAndRestore when it has Configuration_Files.</summary>
public sealed record FilesView(uint Device, bool BackupAndRestore, IReadOnlyList<FileInfoView> Files);

/// <summary>One File object: size in octets (stream) or records (record access); configuration when it is in Configuration_Files.</summary>
public sealed record FileInfoView(string Object, string Name, string Access, ulong? Size, string? FileType, bool ReadOnly, bool? Archive, string? Modified, bool Configuration);

/// <summary>A file's contents: data (stream, base64) or records (base64 each), and text when it is text.</summary>
public sealed record FileContentView(string Object, string Access, long Length, string? Data, IReadOnlyList<string>? Records, string? Text);

/// <summary>POST /devices/{instance}/backup: the Reinitialize password (never logged or kept) and confirm.</summary>
public sealed record BackupRequest(string? Password, bool Confirm);

/// <summary>PUT /devices/{instance}/files/{obj}: the whole new contents, as exactly one of data (base64), text (UTF-8) or records (base64 each).</summary>
public sealed record WriteFileRequest(string? Data, string? Text, IReadOnlyList<string>? Records, bool Confirm);

/// <summary>
/// POST /devices/{instance}/restore: the backup itself or the id of a finished backup job; otherDevice allows one
/// taken from another device. The password is never logged or kept.
/// </summary>
public sealed record RestoreRequest(BACnetToolbox.Engine.Explorer.DeviceBackup? Backup, string? BackupJob, string? Password, bool? OtherDevice, bool Confirm);

/// <summary>POST /devices/{instance}/compliance. pics and ede are the text of an EPICS file and an EDE point list. The password is never logged or kept.</summary>
public sealed record ComplianceRequest(bool WriteTests = false, bool DccTest = false, string? Password = null, string? TestObject = null,
    int? MaxObjects = null, double? Wait = null, string? Pics = null, string? Ede = null, bool Confirm = false);

/// <summary>POST /devices/{instance}/test-sequence: the sequence as JSON, or yaml as text; variables override the sequence's own.</summary>
public sealed record SequenceRequest(System.Text.Json.Nodes.JsonObject? Sequence, string? Yaml, System.Text.Json.Nodes.JsonObject? Variables, bool Confirm = false);

/// <summary>One check or step: status is pass, fail, warn or skip.</summary>
public sealed record TestResultView(string Id, string Group, string Title, string Reference, string Status, string Detail, double Milliseconds);

/// <summary>The result of a compliance or test job. The job succeeds when the run finished; passed says whether the device did.</summary>
public sealed record TestReport(string Title, string Device, string Address, DateTime StartedUtc, double Seconds, bool Passed,
    int Pass, int Fail, int Warn, int Skip, IReadOnlyList<TestResultView> Results)
{
    /// <summary>The engine's report, for GET /jobs/{id}/report; internal, so it is not in the JSON.</summary>
    internal ComplianceReport Source { get; init; } = null!;

    public static string Name(CheckStatus status) => status switch
    {
        CheckStatus.Pass => "pass",
        CheckStatus.Fail => "fail",
        CheckStatus.Warn => "warn",
        _ => "skip",
    };

    public static TestReport From(string title, ComplianceReport r)
    {
        return new TestReport(title, r.Device, r.Address, r.StartedUtc, Math.Round(r.Duration.TotalSeconds, 3), r.Passed,
            r.Count(CheckStatus.Pass), r.Count(CheckStatus.Fail),
            r.Count(CheckStatus.Warn), r.Count(CheckStatus.Skip),
            [.. r.Results.Select(c => new TestResultView(c.Id, c.Group, c.Title, c.Reference, Name(c.Status), c.Detail, Math.Round(c.Duration.TotalMilliseconds, 1)))])
        { Source = r };
    }
}

/// <summary>POST /inventory: the devices heard, or those from low to high; previous is an earlier result (or a project file's site), previousJob a finished job.</summary>
public sealed record InventoryRequest(uint? Low, uint? High, SiteSnapshot? Previous, string? PreviousJob);

/// <summary>change is added, missing, no-answer or changed (with field, before and after).</summary>
public sealed record InventoryChangeView(uint Instance, string Name, string Change, string? Field, string? Before, string? After, string Text);

/// <summary>The result of an inventory job; changes only when there was something to compare with.</summary>
public sealed record InventoryView(DateTimeOffset Taken, IReadOnlyList<SiteDevice> Devices, IReadOnlyList<InventoryChangeView>? Changes);

/// <summary>POST /devices/{instance}/soak: durations as "10m" or "1s", points as "av:1" or "av:1 status-flags", cov as objects.</summary>
public sealed record SoakRequest(string? Duration = null, string? Interval = null, IReadOnlyList<string>? Points = null, IReadOnlyList<string>? Cov = null, double? MinSuccess = null);

/// <summary>The result of a soak job, also when it was cancelled (stoppedEarly). passed: the success rate reached minSuccess.</summary>
public sealed record SoakView(string Title, string Device, string Address, DateTime StartedUtc, double Seconds, bool Passed, bool StoppedEarly, double SuccessRate, double MinSuccess,
    int Requests, int Ok, int Errors, int Rejects, int Aborts, int Timeouts, double P50Ms, double P90Ms, double P95Ms, double P99Ms, double MaxMs,
    int CovNotifications, int CovFailures, IReadOnlyList<string> Points, IReadOnlyDictionary<string, int> ErrorCounts, IReadOnlyList<SoakMinute> Minutes)
{
    /// <summary>The engine's result, for GET /jobs/{id}/report; internal, so it is not in the JSON.</summary>
    internal SoakResult Source { get; init; } = null!;

    internal ReportDocument Document() => HealthReports.Soak(Source, Device, Address, [.. Points], MinSuccess, StartedUtc, StoppedEarly);

    public static SoakView From(uint instance, string address, DateTime startedUtc, SoakResult r, IReadOnlyList<string> points, double minSuccess, bool stopped)
    {
        static double Ms(double v) => Math.Round(v, 2);
        return new SoakView($"BACnet soak: device {instance}", $"device {instance}", address, startedUtc, Math.Round(r.Elapsed.TotalSeconds, 1), r.SuccessRate >= minSuccess, stopped,
            Math.Round(r.SuccessRate, 6), minSuccess, r.Requests, r.Ok, r.Errors, r.Rejects, r.Aborts, r.Timeouts, Ms(r.P50Ms), Ms(r.P90Ms), Ms(r.P95Ms), Ms(r.P99Ms), Ms(r.MaxMs),
            r.CovNotifications, r.CovResubscribeFailures, points, r.ErrorCounts, r.Minutes)
        { Source = r };
    }
}

/// <summary>
/// POST /simulators: B/IP on a named interface; objects as "ai:2,av:1", a simulator profile's JSON (bactb sim --save), or
/// emulation, a device profile (.bacdev.json) without a script, with replay and noLatency.
/// </summary>
public sealed record SimulatorRequest(string? Interface = null, int? Port = null, uint? Instance = null, string? Name = null, string? Objects = null,
    System.Text.Json.JsonElement? Profile = null, IReadOnlyList<string>? Faults = null, string? IpFaults = null, bool? IamToAsker = null, string? Password = null,
    int? MaxApdu = null, string? Segmentation = null, bool Unconfigured = false, string? Serial = null, bool AllowDeleteAll = false, bool Confirm = false,
    System.Text.Json.JsonElement? Emulation = null, string? Replay = null, bool NoLatency = false);

/// <summary>PUT /simulators/{id}/faults: each field given replaces what the simulator has; iamMaxApdu 0 announces the real one.</summary>
public sealed record SimulatorFaultsRequest(IReadOnlyList<string>? Faults = null, string? IpFaults = null, bool? Offline = null, uint? IamMaxApdu = null,
    string? IamSegmentation = null, bool Confirm = false);

/// <summary>PUT /simulators/{id}/objects/{obj}/properties/{prop}: the value as in a write; set inside the simulator, not over the network.</summary>
public sealed record SimulatorValueRequest(System.Text.Json.JsonElement Value, string? Type = null, bool Confirm = false);

/// <summary>A simulator the API started. level is what starting, changing and stopping it needs; log only from GET /simulators/{id}.</summary>
public sealed record SimulatorView(string Id, string Kind, uint Instance, string Name, string Address, string Interface, int Port, string Level, string StartedBy, DateTime StartedUtc,
    int Objects, long Requests, long FaultsInjected, int CovSubscriptions, long CovNotifications, IReadOnlyList<string> Faults, string? IpFaults,
    bool Offline, uint? IamMaxApdu, string? IamSegmentation, long FramesCorrupted, IReadOnlyList<string>? Log);

/// <summary>POST /sites: a site.json and each device profile it names, by that name (nothing is read from disk).</summary>
public sealed record SiteRequest(string? Interface = null, System.Text.Json.JsonElement? Site = null,
    IReadOnlyDictionary<string, System.Text.Json.JsonElement>? Profiles = null, bool Confirm = false);

/// <summary>An emulated site the API started; log only from GET /sites/{id}.</summary>
public sealed record SiteView(string Id, string Name, string Interface, string Level, string StartedBy, DateTime StartedUtc,
    IReadOnlyList<SiteRouterView> Routers, IReadOnlyList<SiteDeviceView> Devices, long Requests, IReadOnlyList<string>? Log);

/// <summary>A site's router: its B/IP address (discover the site there) and the messages it forwarded.</summary>
public sealed record SiteRouterView(string Address, long Forwarded);

public sealed record SiteDeviceView(uint Instance, string Name, long Requests);

/// <summary>
/// POST /analyzers: kind ip or mstp, a name, the trunk's baud rate (mstp), and either file (the capture itself as base64)
/// or source: a capture interface (ip), or a serial port, agent://HOST or sim (mstp), with how long to listen, a capture
/// filter (ip), and an agent's token, certificate fingerprint and whether TLS interception is accepted.
/// </summary>
public sealed record AnalyzerRequest(string? Kind = null, byte[]? File = null, string? Name = null, int? Baud = null,
    string? Source = null, string? Duration = null, string? Filter = null, string? AgentToken = null, string? Fingerprint = null, bool AcceptIntercepted = false)
{
    /// <summary>Without the token, wherever this ends up.</summary>
    public override string ToString() => $"AnalyzerRequest {{ Kind = {Kind}, Source = {Source} }}";
}

/// <summary>GET /analyzers/sources: npcap is its version, or null with npcapProblem.</summary>
public sealed record AnalyzerSourcesView(string? Npcap, string? NpcapProblem, IReadOnlyList<CaptureInterfaceView> Interfaces, IReadOnlyList<string> SerialPorts);

public sealed record CaptureInterfaceView(string Name, string? Description, IReadOnlyList<string> Addresses, bool Up, bool Loopback);

/// <summary>A <c>finding</c> event: an analyzer found something new. count is what it was then.</summary>
public sealed record FindingEventView(string Analyzer, string Kind, string Source, AnalyzerFindingView Finding);

/// <summary>An analysis. ip or mstp (by its kind) has the results; the list leaves them out.</summary>
public sealed record AnalyzerView(string Id, string Kind, string Source, bool Live, string State, string StartedBy, DateTime StartedUtc, string? Error,
    IReadOnlyList<string> Notes, int Transactions, IpAnalysisView? Ip, MstpAnalysisView? Mstp);

/// <summary>A health check that found something: severity info, warning or problem.</summary>
public sealed record AnalyzerFindingView(string Severity, string Kind, string Text, string? Who, DateTime? FirstUtc, long Count);

/// <summary>A BACnet/IP capture: the busiest devices and broadcasters (deviceCount is all of them).</summary>
public sealed record IpAnalysisView(long Packets, long Bacnet, long Malformed, DateTime? FirstUtc, DateTime? LastUtc, double Seconds,
    IReadOnlyList<AnalyzerFindingView> Findings, IReadOnlyDictionary<string, long> Services, IReadOnlyList<IpBroadcasterView> Broadcasters,
    int DeviceCount, IReadOnlyList<IpDeviceView> Devices);

public sealed record IpBroadcasterView(string Source, long Count, double PerMinute);

public sealed record IpDeviceView(string Address, uint? Instance, long RequestsReceived, long RequestsSent, long Replies, long Timeouts, long Retries,
    long Rejects, long Aborts, IReadOnlyDictionary<string, long> Errors, long CovNotifications, long Broadcasts, TimingView? LatencyMs);

/// <summary>A timing in milliseconds.</summary>
public sealed record TimingView(int Count, double Min, double Median, double Mean, double P95, double Max);

/// <summary>An MS/TP trunk. Without fineTiming, times under about 20 ms are approximate. eventCount is all events, events the first of them.</summary>
public sealed record MstpAnalysisView(int Baud, bool FineTiming, double Seconds, int ValidFrames, IReadOnlyDictionary<string, int> FramesByType,
    int HeaderCrcErrors, int DataCrcErrors, int TruncatedFrames, int TooLongFrames, int LineErrors, long Octets, long NoiseOctets,
    double Utilisation, double PollOverhead, IReadOnlyList<int> Ring, int RingChanges, int LostTokens, TimingView? TokenLoopMs,
    int? HighestMaster, int? HighestPolled, int? SuggestedMaxMaster, IReadOnlyList<string> Hints, IReadOnlyList<AnalyzerFindingView> Findings, IReadOnlyList<MstpNodeView> Nodes,
    int EventCount, IReadOnlyList<MstpEventView> Events);

public sealed record MstpNodeView(int Mac, string Role, int FramesSent, int TokensSent, int TokensReceived, int MissedTokens, int DropOuts,
    int TimesPolled, int PollReplies, int RequestsSent, int RepliesSent, int RepliesPostponed, int RequestsUnanswered, int LateReplies, int Retries, int Broadcasts,
    int DataCrcErrors, int ErrorsOnItsTurn, TimingView? UsageDelayMs, TimingView? TokenHoldMs, TimingView? TokenLoopMs, TimingView? ReplyLatencyMs);

public sealed record MstpEventView(DateTime TimeUtc, string Kind, string Text, int? Node);

/// <summary>GET /analyzers/{id}/transactions: total matching, and one page of them.</summary>
public sealed record AnalyzerTransactionsView(int Total, int Offset, IReadOnlyList<AnalyzerTransactionView> Items);

/// <summary>A confirmed request: outcome ok, error …, reject …, abort …; on IP timeout, on MS/TP postponed or unanswered.</summary>
public sealed record AnalyzerTransactionView(DateTime TimeUtc, string Client, string Server, int? InvokeId, string Service, string Outcome, double? LatencyMs, int? Segments, int Retries);
