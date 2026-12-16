using System.Diagnostics;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Simulator;

/// <summary>A write of one property (from the network, or about to be applied).</summary>
public sealed record PropertyWrite(ObjectIdentifier Object, PropertyIdentifier Property, IReadOnlyList<BacnetValue> Value, byte? Priority);

public sealed record SimDeviceOptions
{
    public uint Instance { get; init; } = 1234;

    public string Name { get; init; } = "Simulated device";

    public ushort VendorId { get; init; } = 999;

    public string VendorName { get; init; } = "BACnet Tool Box";

    public string ModelName { get; init; } = "Simulator";

    public string FirmwareRevision { get; init; } = "1.0";

    public string ApplicationSoftwareVersion { get; init; } = "1.0";

    public string Location { get; init; } = "";

    public string Description { get; init; } = "";

    public int MaxApduAccepted { get; init; } = 1476;

    public Segmentation Segmentation { get; init; } = Segmentation.SegmentedBoth;

    public byte WindowSize { get; init; } = 16;

    /// <summary>Password for DeviceCommunicationControl and ReinitializeDevice (null: none). A stand-in, never a real device's.</summary>
    public string? Password { get; init; }

    public int MaxCovSubscriptions { get; init; } = 64;

    /// <summary>How long the device is silent after ReinitializeDevice cold/warm start.</summary>
    public TimeSpan RestartTime { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>How often functions, trend logs and COV lifetimes are updated.</summary>
    public TimeSpan TickInterval { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>Broadcast I-Am when started (and after a restart).</summary>
    public bool AnnounceOnStart { get; init; } = true;

    /// <summary>
    /// Answer Who-Is with an I-Am sent to the asker instead of a broadcast, as some devices do. Clients then find the
    /// device where broadcasts do not arrive (containers, CI on loopback, some VPNs).
    /// </summary>
    public bool IAmToAsker { get; init; }

    /// <summary>
    /// No device instance yet (135-2020 §16.11): the Device object is 4194303, Who-Is gets no answer, and Who-Am-I is
    /// sent every <see cref="WhoAmIInterval"/> until a You-Are with this vendor, model and serial number gives it
    /// one.
    /// </summary>
    public bool Unconfigured { get; init; }

    /// <summary>Serial_Number of the Device object, and what Who-Am-I / You-Are match on.</summary>
    public string SerialNumber { get; init; } = "SIM-0001";

    public TimeSpan WhoAmIInterval { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>DeleteObject may delete any object but the Device object, not only those made by CreateObject.</summary>
    public bool AllowDeleteAll { get; init; }

    public int Seed { get; init; } = Environment.TickCount;
}

/// <summary>
/// A simulated BACnet device on any datalink: a Device object and standard objects (analog, binary,
/// multi-state, trend log) with working priority arrays, COV, trend logging, ReadRange,
/// DeviceCommunicationControl and ReinitializeDevice. <see cref="Faults"/> rules turn any reply into an
/// Error, Reject, Abort, silence, delay, duplicate, wrong invoke ID or broken segmentation.
/// </summary>
public sealed partial class SimulatedDevice : IAsyncDisposable
{
    private static readonly PropertyIdentifier[] ArrayProperties =
    [
        PropertyIdentifier.ObjectList, PropertyIdentifier.StructuredObjectList, PropertyIdentifier.PriorityArray,
        PropertyIdentifier.StateText, PropertyIdentifier.PropertyList, PropertyIdentifier.ConfigurationFiles,
    ];

    private static readonly int[] ServicesExecuted = [0, 3, 4, 5, 6, 7, 10, 11, 12, 14, 15, 16, 17, 19, 20, 26, 27, 31, 32, 33, 34, 35, 36, 38, 39, 41, 48];

    private readonly Lock _gate = new();
    private readonly NetworkLayer _network;
    private readonly ServerTransactions _server;
    private readonly List<SimObject> _objects = [];
    private readonly Dictionary<ObjectIdentifier, SimObject> _byId = [];
    /// <summary>
    /// COV subscriptions by subscriber, process, object, (for SubscribeCOVProperty and …Multiple) property, and
    /// whether SubscribeCOVPropertyMultiple made it.
    /// </summary>
    private readonly Dictionary<(BacnetAddress, uint, ObjectIdentifier, PropertyReference?, bool), CovSubscription> _cov = [];
    private readonly List<PropertyWrite> _written = [];
    private readonly Random _random;
    private readonly Stopwatch _uptime = Stopwatch.StartNew();
    private readonly CancellationTokenSource _stop = new();
    private Task? _ticker;
    private TimeSpan _clockOffset;
    private uint _databaseRevision = 1;
    private byte _nextInvokeId;
    private DateTime? _offlineUntil;
    private DateTime? _dccUntil;
    private bool _scheduling;
    private BackupState _backup = BackupState.Idle;
    private DateTime _backupActivity;
    private Dictionary<ObjectIdentifier, SimFile>? _beforeRestore;
    private readonly HashSet<ObjectIdentifier> _schedulesRun = [];
    private readonly HashSet<ObjectIdentifier> _remoteTargetsLogged = [];

    public SimulatedDevice(NetworkLayer network, SimDeviceOptions options, IEnumerable<SimObject>? objects = null)
    {
        _network = network;
        Options = options;
        _random = new Random(options.Seed);
        var list = objects?.ToList() ?? [];

        // A recorded device brings its own Device object (in its place in Object_List); otherwise build one.
        var supplied = list.FirstOrDefault(o => o.Type == ObjectType.Device);
        Device = supplied ?? BuildDevice(options.Unconfigured ? ObjectIdentifier.MaxInstance : options.Instance);
        if (supplied is null)
        {
            Add(Device);
        }
        else if (supplied.Verbatim)
        {
            if (supplied.Has(PropertyIdentifier.LocalDate))
            {
                supplied.Computed(PropertyIdentifier.LocalDate, () => [new BacnetValue.DateValue(BacnetDate.FromDate(DateOnly.FromDateTime(Now)))]);
            }

            if (supplied.Has(PropertyIdentifier.LocalTime))
            {
                supplied.Computed(PropertyIdentifier.LocalTime, () =>
                {
                    var now = Now;
                    return [new BacnetValue.TimeValue(new BacnetTime((byte)now.Hour, (byte)now.Minute, (byte)now.Second, (byte)(now.Millisecond / 10)))];
                });
            }
        }

        foreach (var o in list)
        {
            Add(o);
        }

        if (supplied?.Verbatim != true && _objects.Any(o => o.File is not null))
        {
            AddBackupProperties();
        }

        _server = new ServerTransactions(network, new ServerOptions
        {
            MaxApduAccepted = Math.Min(options.MaxApduAccepted, network.MaxApduLength),
            Segmentation = options.Segmentation,
            WindowSize = options.WindowSize,
        }, HandleAsync);
        network.ApduReceived += OnApdu;
    }

    public SimDeviceOptions Options { get; }

    public NetworkLayer Network => _network;

    /// <summary>The Device object (replaced when an unconfigured device is given its instance by You-Are).</summary>
    public SimObject Device { get; private set; }

    public ObjectIdentifier Id => Device.Id;

    /// <summary>Services, errors and reply times recorded from a real device (defaults: the simulator's own).</summary>
    public EmulationBehaviour Behaviour { get; init; } = new();

    /// <summary>
    /// Asked first for every confirmed request: a reply to send as it is (replay of a recording), or null to
    /// handle the request normally.
    /// </summary>
    public Func<ConfirmedRequest, ServerReply?>? Intercept { get; set; }

    /// <summary>Fault rules, checked in order for every confirmed request. Change freely while running.</summary>
    public List<FaultRule> Faults { get; } = [];

    public DeviceFaults DeviceFaults { get; set; } = new();

    public EnableDisable Communication { get; private set; } = EnableDisable.Enable;

    private long _requestsReceived;
    private long _faultsInjected;
    private long _covNotificationsSent;

    public long RequestsReceived => Interlocked.Read(ref _requestsReceived);

    public long FaultsInjected => Interlocked.Read(ref _faultsInjected);

    public long CovNotificationsSent => Interlocked.Read(ref _covNotificationsSent);

    public int CovSubscriptionCount
    {
        get
        {
            lock (_gate)
            {
                return _cov.Count;
            }
        }
    }

    public IReadOnlyList<SimObject> Objects
    {
        get
        {
            lock (_gate)
            {
                return [.. _objects];
            }
        }
    }

    /// <summary>What the device does, in plain words (requests, faults fired, COV, restarts).</summary>
    public event Action<string>? Log;

    /// <summary>Set the device's clock (as TimeSynchronization does); schedules and calendars follow it on the next tick.</summary>
    public void SetClock(DateTime now)
    {
        lock (_gate)
        {
            _clockOffset = now - DateTime.Now;
        }
    }

    /// <summary>Clock of the device (moved by TimeSynchronization).</summary>
    public DateTime Now => DateTime.Now + _clockOffset;

    public SimObject? Find(ObjectIdentifier id)
    {
        lock (_gate)
        {
            if (id.Type == ObjectType.Device && id.Instance == ObjectIdentifier.MaxInstance)
            {
                return Device;
            }

            return _byId.GetValueOrDefault(id);
        }
    }

    public void Add(SimObject o)
    {
        lock (_gate)
        {
            if (!_byId.TryAdd(o.Id, o))
            {
                throw new ArgumentException($"{o.Id} already exists.", nameof(o));
            }

            _objects.Add(o);
            _databaseRevision++;
        }
    }

    /// <summary>Start the timers and announce the device.</summary>
    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        _ticker = Task.Run(() => TickLoopAsync(_stop.Token), CancellationToken.None);
        if (IsUnconfigured)
        {
            _whoAmI = Task.Run(() => WhoAmILoopAsync(_stop.Token), CancellationToken.None);
        }
        else if (Options.AnnounceOnStart)
        {
            await SendIAmAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Asked before a write from the network is applied (after the object, property and writability checks),
    /// under the device lock: an error refuses the write with it, null lets it through.
    /// </summary>
    public Func<PropertyWrite, BacnetError?>? WriteFilter { get; set; }

    /// <summary>A write from the network was applied (raised after the reply is decided, outside the lock).</summary>
    public event Action<PropertyWrite>? Written;

    /// <summary>Run <paramref name="action"/> holding the device lock (re-entrant), so it does not interleave with requests.</summary>
    public void RunLocked(Action action)
    {
        lock (_gate)
        {
            action();
        }
    }

    /// <summary>Read a property as the network would (errors included).</summary>
    public (IReadOnlyList<BacnetValue>? Value, BacnetError? Error) ReadValue(ObjectIdentifier id, PropertyIdentifier property, uint? index = null)
    {
        lock (_gate)
        {
            return Read(id, property, index);
        }
    }

    /// <summary>
    /// Set a stored property from the outside (scripts, control panel), whether or not it is writable from the
    /// network; Present_Value of a commandable object sets Relinquish_Default. Raises COV as needed.
    /// </summary>
    public void SetProperty(ObjectIdentifier id, PropertyIdentifier property, IReadOnlyList<BacnetValue> value)
    {
        var o = Find(id) ?? throw new ArgumentException($"No object {id}.", nameof(id));
        lock (_gate)
        {
            if (property == PropertyIdentifier.PresentValue)
            {
                o.SetPresentValue(value is [var one] ? one : throw new ArgumentException("Present_Value takes one value.", nameof(value)));
            }
            else
            {
                o.Set(property, value);
            }
        }

        // Any property can be monitored with SubscribeCOVProperty.
        CheckCov(o);
    }

    /// <summary>
    /// Make Present_Value of <paramref name="id"/> follow <paramref name="function"/> (null: hold the value it has).
    /// The function only runs while the object is in service.
    /// </summary>
    public void SetFunction(ObjectIdentifier id, ValueFunction? function)
    {
        var o = Find(id) ?? throw new ArgumentException($"No object {id}.", nameof(id));
        lock (_gate)
        {
            o.Function = function;
        }
    }

    /// <summary>Answer nothing at all (true) or come back on line (false), keeping the I-Am faults.</summary>
    public bool Offline
    {
        get => DeviceFaults.Offline;
        set
        {
            DeviceFaults = DeviceFaults with { Offline = value };
            Log?.Invoke(value ? "Taken off line: no replies, no I-Am" : "Back on line");
        }
    }

    /// <summary>Restarting after ReinitializeDevice (off line until the restart time is over).</summary>
    public bool Restarting => _offlineUntil is { } until && DateTime.UtcNow < until;

    /// <summary>Broadcast an I-Am now.</summary>
    public Task AnnounceAsync(CancellationToken cancellationToken = default) => IsOffline ? Task.CompletedTask : SendIAmAsync(cancellationToken);

    /// <summary>Change Present_Value from the outside (control panel, scripts); raises COV as needed.</summary>
    public void SetPresentValue(ObjectIdentifier id, BacnetValue value)
    {
        var o = Find(id) ?? throw new ArgumentException($"No object {id}.", nameof(id));
        lock (_gate)
        {
            o.SetPresentValue(value);
        }

        CheckCov(o);
    }

    // ---- unconfirmed -----------------------------------------------------------------------------

    private void OnApdu(ApduReceived e)
    {
        if (e.Apdu is not UnconfirmedRequestPdu u || IsOffline)
        {
            return;
        }

        if (Communication == EnableDisable.Disable)
        {
            return;
        }

        switch (u.Service)
        {
            case UnconfirmedService.IAm when ServiceCodec.Decode<IAm>(u.ServiceData).Value is { } iam && iam.Device != Id:
                HeardIAm(e.Source, iam);
                break;

            case UnconfirmedService.WhoIs when !IsUnconfigured && ServiceCodec.Decode<WhoIs>(u.ServiceData).Value is { } whoIs
                && (whoIs.LowLimit is null || (Id.Instance >= whoIs.LowLimit && Id.Instance <= whoIs.HighLimit)):
                _ = SendIAmAsync(CancellationToken.None, Options.IAmToAsker ? e.Source : null);
                break;

            case UnconfirmedService.WhoHas when ServiceCodec.Decode<WhoHas>(u.ServiceData).Value is { } whoHas
                && (whoHas.LowLimit is null || (Id.Instance >= whoHas.LowLimit && Id.Instance <= whoHas.HighLimit)):
                var match = Objects.FirstOrDefault(o => whoHas.ObjectId is { } oid ? o.Id == oid : o.Name == whoHas.ObjectName?.Value);
                if (match is not null)
                {
                    var ihave = new IHave(Id, match.Id, BacnetCharacterString.Utf8(match.Name));
                    _ = SendUnconfirmedAsync(Options.IAmToAsker ? e.Source : BacnetAddress.GlobalBroadcast, UnconfirmedService.IHave, ServiceCodec.Encode(ihave));
                }

                break;

            case UnconfirmedService.TimeSynchronization or UnconfirmedService.UtcTimeSynchronization
                when ServiceCodec.Decode<TimeSynchronization>(u.ServiceData).Value is { Date: var d, Time: var t } && d.ToDate() is { } date:
                var set = date.ToDateTime(new TimeOnly(t.Hour, t.Minute, t.Second, t.Hundredths * 10 % 1000));
                if (u.Service == UnconfirmedService.UtcTimeSynchronization)
                {
                    set = set.ToLocalTime();
                }

                var moved = set - Now;
                _clockOffset = set - DateTime.Now;
                Log?.Invoke($"Clock set to {set:yyyy-MM-dd HH:mm:ss} by {e.Source}");
                AuditTimeChange(moved);
                break;

            case UnconfirmedService.UnconfirmedAuditNotification when ServiceCodec.Decode<AuditNotificationRequest>(u.ServiceData).Value is { } audit:
                ReceivedUnconfirmedAudit(audit);
                break;

            case UnconfirmedService.UnconfirmedTextMessage when ServiceCodec.Decode<TextMessageRequest>(u.ServiceData).Value is { } text:
                ReceivedText(e.Source, text, confirmed: false);
                break;

            case UnconfirmedService.YouAre when ServiceCodec.Decode<YouAre>(u.ServiceData).Value is { } youAre:
                HeardYouAre(e.Source, youAre);
                break;
        }
    }

    private Task SendIAmAsync(CancellationToken ct, BacnetAddress? to = null)
    {
        var iam = new IAm(Id, DeviceFaults.IAmMaxApdu ?? (uint)_server.Options.MaxApduAccepted, DeviceFaults.IAmSegmentation ?? Options.Segmentation, Options.VendorId);
        return SendUnconfirmedAsync(to ?? BacnetAddress.GlobalBroadcast, UnconfirmedService.IAm, ServiceCodec.Encode(iam), ct);
    }

    /// <summary>
    /// Send an unconfirmed request (I-Am, Who-Is, notifications). A send the network refuses (no route, interface
    /// down, a broadcast the OS will not send) is logged and dropped: the device keeps running, as a real one would.
    /// </summary>
    private async Task SendUnconfirmedAsync(BacnetAddress to, UnconfirmedService service, byte[] data, CancellationToken ct = default)
    {
        try
        {
            await _network.SendApduAsync(to, new UnconfirmedRequestPdu(service) { ServiceData = data }, false, cancellationToken: ct).ConfigureAwait(false);
        }
        catch (System.Net.Sockets.SocketException e)
        {
            Log?.Invoke($"Could not send {BacnetNames.Of(service)} to {to}: {e.Message}");
        }
    }

    private bool IsOffline => DeviceFaults.Offline || (_offlineUntil is { } until && DateTime.UtcNow < until);

    // ---- confirmed -------------------------------------------------------------------------------

    private async Task<ServerReply> HandleAsync(ConfirmedRequest request, CancellationToken ct)
    {
        if (IsOffline)
        {
            return new ServerReply.None();
        }

        // Disabled: only DCC and ReinitializeDevice are answered [135 §16.1].
        if (Communication == EnableDisable.Disable && request.Service is not (ConfirmedService.DeviceCommunicationControl or ConfirmedService.ReinitializeDevice))
        {
            return new ServerReply.None();
        }

        Interlocked.Increment(ref _requestsReceived);
        if (Intercept?.Invoke(request) is { } replayed)
        {
            return WithLatency(replayed);
        }

        if (Behaviour.Services is { } services && !services.Contains(request.Service))
        {
            return WithLatency(Behaviour.UnsupportedService.ToServerReply());
        }

        var rule = FindRule(request);
        if (rule is { Kind: FaultKind.Error or FaultKind.Reject or FaultKind.Abort or FaultKind.Drop })
        {
            Fired(rule, request);
            return rule.Apply(new ServerReply.None(), request.Service);
        }

        ServerReply reply;
        List<PropertyWrite> written;
        lock (_gate)
        {
            reply = Execute(request);
            Audit(request, reply);
            written = [.. _written];
            _written.Clear();
        }

        foreach (var w in written)
        {
            Written?.Invoke(w);
        }

        if (reply is ServerReply.Simple && request.Service == ConfirmedService.ReinitializeDevice
            && ServiceCodec.Decode<ReinitializeDeviceRequest>(request.ServiceData).Value?.State is ReinitializedState.Coldstart or ReinitializedState.Warmstart)
        {
            _ = Task.Run(() => RestartAsync(request), CancellationToken.None);
        }

        if (rule is not null)
        {
            Fired(rule, request);
            reply = rule.Apply(reply, request.Service);
        }

        await Task.CompletedTask.ConfigureAwait(false);
        return WithLatency(reply);
    }

    /// <summary>Hold the reply for one of the recorded reply times (unless a fault rule already delays it).</summary>
    private ServerReply WithLatency(ServerReply reply)
    {
        if (Behaviour.LatencyMs is not { Count: > 0 } samples || reply is ServerReply.None || reply.Faults?.Delay > TimeSpan.Zero)
        {
            return reply;
        }

        double ms;
        lock (_random)
        {
            ms = samples[_random.Next(samples.Count)] - Behaviour.LatencyBiasMs;
        }

        return ms < 1 ? reply : reply with { Faults = (reply.Faults ?? new()) with { Delay = TimeSpan.FromMilliseconds(ms) } };
    }

    private FaultRule? FindRule(ConfirmedRequest request)
    {
        FaultRule[] rules;
        lock (Faults)
        {
            rules = [.. Faults];
        }

        if (rules.Length == 0)
        {
            return null;
        }

        var targets = Targets(request);
        lock (_random)
        {
            return rules.FirstOrDefault(r => r.Matches(request.Service, targets) && r.Fire(_random));
        }
    }

    private void Fired(FaultRule rule, ConfirmedRequest request)
    {
        Interlocked.Increment(ref _faultsInjected);
        Log?.Invoke($"Fault: {BacnetNames.Of(request.Service)} from {request.Source} → {rule}");
    }

    /// <summary>Objects and properties a request names, for matching fault rules.</summary>
    private static List<(ObjectIdentifier Object, PropertyIdentifier? Property)> Targets(ConfirmedRequest r)
    {
        var data = r.ServiceData;
        return r.Service switch
        {
            ConfirmedService.ReadProperty when ServiceCodec.Decode<ReadPropertyRequest>(data).Value is { } x => [(x.ObjectId, x.Property)],
            ConfirmedService.WriteProperty when ServiceCodec.Decode<WritePropertyRequest>(data).Value is { } x => [(x.ObjectId, x.Property)],
            ConfirmedService.ReadPropertyMultiple when ServiceCodec.Decode<ReadPropertyMultipleRequest>(data).Value is { } x =>
                [.. x.Specifications.SelectMany(s => s.Properties.Select(p => (s.ObjectId, (PropertyIdentifier?)p.Property)))],
            ConfirmedService.WritePropertyMultiple when ServiceCodec.Decode<WritePropertyMultipleRequest>(data).Value is { } x =>
                [.. x.Specifications.SelectMany(s => s.Properties.Select(p => (s.ObjectId, (PropertyIdentifier?)p.Property)))],
            ConfirmedService.SubscribeCov when ServiceCodec.Decode<SubscribeCovRequest>(data).Value is { } x => [(x.MonitoredObject, null)],
            ConfirmedService.SubscribeCovProperty when ServiceCodec.Decode<SubscribeCovPropertyRequest>(data).Value is { } x => [(x.MonitoredObject, x.MonitoredProperty.Property)],
            ConfirmedService.SubscribeCovPropertyMultiple when ServiceCodec.Decode<SubscribeCovPropertyMultipleRequest>(data).Value is { } x =>
                [.. x.Specifications.SelectMany(sp => sp.References.Select(c => (sp.MonitoredObject, (PropertyIdentifier?)c.MonitoredProperty.Property)))],
            ConfirmedService.ReadRange when ServiceCodec.Decode<ReadRangeRequest>(data).Value is { } x => [(x.ObjectId, x.Property)],
            ConfirmedService.AtomicReadFile when ServiceCodec.Decode<AtomicReadFileRequest>(data).Value is { } x => [(x.FileId, null)],
            ConfirmedService.AtomicWriteFile when ServiceCodec.Decode<AtomicWriteFileRequest>(data).Value is { } x => [(x.FileId, null)],
            _ => [],
        };
    }

    private ServerReply Execute(ConfirmedRequest r) => r.Service switch
    {
        ConfirmedService.ReadProperty => Decode<ReadPropertyRequest>(r, ReadProperty),
        ConfirmedService.ReadPropertyMultiple => Decode<ReadPropertyMultipleRequest>(r, ReadPropertyMultiple),
        ConfirmedService.WriteProperty => Decode<WritePropertyRequest>(r, WriteProperty),
        ConfirmedService.WritePropertyMultiple => Decode<WritePropertyMultipleRequest>(r, WritePropertyMultiple),
        ConfirmedService.SubscribeCov => Decode<SubscribeCovRequest>(r, req => SubscribeCov(r.Source, req)),
        ConfirmedService.SubscribeCovProperty => Decode<SubscribeCovPropertyRequest>(r, req => SubscribeCovProperty(r.Source, req)),
        ConfirmedService.SubscribeCovPropertyMultiple => Decode<SubscribeCovPropertyMultipleRequest>(r, req => SubscribeCovPropertyMultiple(r.Source, req)),
        ConfirmedService.ReadRange => Decode<ReadRangeRequest>(r, req => ReadRange(r, req)),
        ConfirmedService.DeviceCommunicationControl => Decode<DeviceCommunicationControlRequest>(r, CommunicationControl),
        ConfirmedService.ReinitializeDevice => Decode<ReinitializeDeviceRequest>(r, Reinitialize),
        ConfirmedService.AtomicReadFile => Decode<AtomicReadFileRequest>(r, ReadFile),
        ConfirmedService.AtomicWriteFile => Decode<AtomicWriteFileRequest>(r, WriteFile),
        ConfirmedService.AcknowledgeAlarm => Decode<AcknowledgeAlarmRequest>(r, AcknowledgeAlarm),
        ConfirmedService.GetAlarmSummary => Decode<EmptyBody>(r, GetAlarmSummary),
        ConfirmedService.GetEventInformation => Decode<GetEventInformationRequest>(r, GetEventInformation),
        ConfirmedService.GetEnrollmentSummary => Decode<GetEnrollmentSummaryRequest>(r, GetEnrollmentSummary),
        ConfirmedService.CreateObject => Decode<CreateObjectRequest>(r, CreateObject),
        ConfirmedService.DeleteObject => Decode<ObjectIdentifierBody>(r, DeleteObject),
        ConfirmedService.ConfirmedTextMessage => Decode<TextMessageRequest>(r, req => ReceivedText(r.Source, req, confirmed: true)),
        ConfirmedService.AuditLogQuery when AuditLogs.Any() => Decode<AuditLogQueryRequest>(r, AuditLogQuery),
        ConfirmedService.ConfirmedAuditNotification when AuditLogs.Any() => Decode<AuditNotificationRequest>(r, ReceivedAudit),
        _ => new ServerReply.Reject(RejectReason.UnrecognizedService),
    };

    private static ServerReply Decode<T>(ConfirmedRequest r, Func<T, ServerReply> handle)
        where T : IBacnetService<T>
    {
        var decoded = ServiceCodec.Decode<T>(r.ServiceData);
        if (decoded.Success)
        {
            return handle(decoded.Value!);
        }

        var reason = decoded.Error!.ToString() is var text && text.Contains("unexpected octets", StringComparison.OrdinalIgnoreCase) ? RejectReason.TooManyArguments
            : text.Contains("end of data", StringComparison.OrdinalIgnoreCase) || text.Contains("missing", StringComparison.OrdinalIgnoreCase) ? RejectReason.MissingRequiredParameter
            : RejectReason.InvalidTag;
        return new ServerReply.Reject(reason);
    }

    private static ServerReply.ErrorReply Error(ErrorClass c, ErrorCode code) => new(ServiceCodec.Encode(new BacnetError(c, code)));

    // ---- ReadProperty / ReadPropertyMultiple ------------------------------------------------------

    private (IReadOnlyList<BacnetValue>? Value, BacnetError? Error) Read(ObjectIdentifier id, PropertyIdentifier p, uint? index)
    {
        var o = id.Type == ObjectType.Device && id.Instance == ObjectIdentifier.MaxInstance ? Device : _byId.GetValueOrDefault(id);
        if (o is null)
        {
            return (null, Behaviour.UnknownObject);
        }

        if (o.ErrorOf(p) is { } recorded)
        {
            return (null, recorded);
        }

        if (p is PropertyIdentifier.All or PropertyIdentifier.Required or PropertyIdentifier.Optional || (p == PropertyIdentifier.LogBuffer && (o.Trend is not null || o.Audit is not null)))
        {
            return (null, new BacnetError(ErrorClass.Property, ErrorCode.ReadAccessDenied));
        }

        if (o.Get(p) is not { } value)
        {
            return (null, Behaviour.UnknownProperty);
        }

        if (index is null)
        {
            return (value, null);
        }

        if (!IsArray(o, p) && !Behaviour.ScalarsAreArrays)
        {
            return (null, Behaviour.NotAnArray);
        }

        // Arrays of constructed elements (Weekly_Schedule, Exception_Schedule, …): count and pick whole elements, not tagged values.
        if (PropertyDatatypes.Find(p, o.Type) is { Shape: PropertyShape.Array } datatype
            && PropertyDatatypes.Decode(p, null, value, o.Type).Value is { } typed)
        {
            return index == 0 ? ([BacnetValue.Unsigned((ulong)typed.Items.Count)], null)
                : index <= typed.Items.Count ? (PropertyDatatypes.Encode(new TypedPropertyValue(datatype, [typed.Items[(int)index - 1]])), null)
                : (null, Behaviour.InvalidArrayIndex);
        }

        return index == 0 ? ([BacnetValue.Unsigned((ulong)value.Count)], null)
            : index <= value.Count ? ([value[(int)index - 1]], null)
            : (null, Behaviour.InvalidArrayIndex);
    }

    private ServerReply ReadProperty(ReadPropertyRequest req)
    {
        var (value, error) = Read(req.ObjectId, req.Property, req.ArrayIndex);
        var id = req.ObjectId.Type == ObjectType.Device && req.ObjectId.Instance == ObjectIdentifier.MaxInstance ? Id : req.ObjectId;
        return error is not null
            ? new ServerReply.ErrorReply(ServiceCodec.Encode(error))
            : new ServerReply.Complex(ServiceCodec.Encode(new ReadPropertyAck(id, req.Property, req.ArrayIndex, value!)));
    }

    /// <summary>Properties that are BACnetARRAYs, so an array index is allowed.</summary>
    private static bool IsArray(SimObject o, PropertyIdentifier p) =>
        ArrayProperties.Contains(p) || (p == PropertyIdentifier.Priority && o.Type == ObjectType.NotificationClass)
            || p is PropertyIdentifier.WeeklySchedule or PropertyIdentifier.ExceptionSchedule or PropertyIdentifier.EventTimeStamps
            or PropertyIdentifier.EventMessageTexts or PropertyIdentifier.SubordinateList or PropertyIdentifier.Action;

    private ServerReply ReadPropertyMultiple(ReadPropertyMultipleRequest req)
    {
        if (Behaviour.ReadAll is { } noAll && req.Specifications.Any(s => s.Properties.Any(p => p.Property is PropertyIdentifier.All or PropertyIdentifier.Required or PropertyIdentifier.Optional)))
        {
            return noAll.ToServerReply();
        }

        var results = new List<ReadAccessResult>();
        foreach (var spec in req.Specifications)
        {
            var o = spec.ObjectId.Type == ObjectType.Device && spec.ObjectId.Instance == ObjectIdentifier.MaxInstance ? Device : _byId.GetValueOrDefault(spec.ObjectId);
            var id = o?.Id ?? spec.ObjectId;
            var items = new List<ReadResult>();
            foreach (var p in spec.Properties)
            {
                if (o is not null && p.Property is PropertyIdentifier.All or PropertyIdentifier.Required or PropertyIdentifier.Optional)
                {
                    var props = o.Properties.Where(x => x != PropertyIdentifier.LogBuffer || (o.Trend is null && o.Audit is null)).Where(x => p.Property switch
                    {
                        PropertyIdentifier.Required => o.IsRequired(x),
                        PropertyIdentifier.Optional => !o.IsRequired(x),
                        _ => true,
                    });
                    foreach (var x in props)
                    {
                        var (v, e) = Read(id, x, null);
                        items.Add(new ReadResult(x, null, v, e));
                    }

                    continue;
                }

                var (value, error) = Read(id, p.Property, p.ArrayIndex);
                items.Add(new ReadResult(p.Property, p.ArrayIndex, value, error));
            }

            results.Add(new ReadAccessResult(id, items));
        }

        return new ServerReply.Complex(ServiceCodec.Encode(new ReadPropertyMultipleAck(results)));
    }

    // ---- WriteProperty / WritePropertyMultiple ----------------------------------------------------

    private ServerReply WriteProperty(WritePropertyRequest req) =>
        Write(req.ObjectId, req.Property, req.ArrayIndex, req.Value, req.Priority) is { } error ? Error(error.Class, error.Code) : new ServerReply.Simple();

    private ServerReply WritePropertyMultiple(WritePropertyMultipleRequest req)
    {
        foreach (var spec in req.Specifications)
        {
            foreach (var p in spec.Properties)
            {
                if (Write(spec.ObjectId, p.Property, p.ArrayIndex, p.Value, p.Priority) is { } error)
                {
                    return new ServerReply.ErrorReply(ServiceCodec.Encode(new WritePropertyMultipleError(error, new ObjectPropertyReference(spec.ObjectId, p.Property, p.ArrayIndex))));
                }
            }
        }

        return new ServerReply.Simple();
    }

    private BacnetError? Write(ObjectIdentifier id, PropertyIdentifier p, uint? index, IReadOnlyList<BacnetValue> value, byte? priority)
    {
        var o = id.Type == ObjectType.Device && id.Instance == ObjectIdentifier.MaxInstance ? Device : _byId.GetValueOrDefault(id);
        if (o is null)
        {
            return Behaviour.UnknownObject;
        }

        if (!o.Has(p))
        {
            return Behaviour.UnknownProperty;
        }

        var writable = o.IsWritable(p) || (p == PropertyIdentifier.PresentValue && o.OutOfService);
        if (!writable)
        {
            return o.WriteErrorOf(p) ?? Behaviour.WriteDenied;
        }

        if (p is PropertyIdentifier.WeeklySchedule or PropertyIdentifier.ExceptionSchedule or PropertyIdentifier.EffectivePeriod
            or PropertyIdentifier.DateList or PropertyIdentifier.ListOfObjectPropertyReferences or PropertyIdentifier.RecipientList)
        {
            return WriteConstructed(o, p, index, value, priority);
        }

        if (o.Type == ObjectType.EventEnrollment && p is PropertyIdentifier.EventParameters or PropertyIdentifier.ObjectPropertyReference)
        {
            if (index is not null)
            {
                return Behaviour.NotAnArray;
            }

            if (WriteFilter?.Invoke(new PropertyWrite(o.Id, p, value, priority)) is { } filtered)
            {
                return filtered;
            }

            if (CheckEnrollmentWrite(p, value) is { } enrollmentError)
            {
                return enrollmentError;
            }

            o.Set(p, value);
            _pendingEvents.Remove(o.Id);
            _enrollmentMarks.Remove(o.Id);
            _written.Add(new PropertyWrite(o.Id, p, value, priority));
            return null;
        }

        if (p == PropertyIdentifier.Priority && o.Type == ObjectType.NotificationClass)
        {
            if (WriteFilter?.Invoke(new PropertyWrite(o.Id, p, value, priority)) is { } filtered)
            {
                return filtered;
            }

            if (WritePriority(o, index, value) is { } priorityError)
            {
                return priorityError;
            }

            _written.Add(new PropertyWrite(o.Id, p, value, priority));
            return null;
        }

        if (index is not null)
        {
            return IsArray(o, p) ? Behaviour.WriteDenied : Behaviour.NotAnArray;
        }

        if (value.Count != 1)
        {
            return new BacnetError(ErrorClass.Property, ErrorCode.InvalidDataType);
        }

        if (CheckEventWrite(o, p, value[0]) is { } eventError)
        {
            return eventError;
        }

        var v = value[0];
        if (!_scheduling && WriteFilter?.Invoke(new PropertyWrite(o.Id, p, value, priority)) is { } refused)
        {
            return refused;
        }

        BacnetError? Bad(ErrorCode code) => new BacnetError(ErrorClass.Property, code);
        switch (p)
        {
            case PropertyIdentifier.PresentValue or PropertyIdentifier.RelinquishDefault:
                if (v is BacnetValue.NullValue)
                {
                    if (p != PropertyIdentifier.PresentValue || !o.IsCommandable)
                    {
                        return Bad(ErrorCode.InvalidDataType);
                    }
                }
                else if (CheckPresentValue(o, v) is { } bad)
                {
                    return Bad(bad);
                }

                if (p == PropertyIdentifier.PresentValue && o.IsCommandable)
                {
                    var prio = priority ?? 16;
                    if (prio is < 1 or > 16)
                    {
                        return new BacnetError(ErrorClass.Services, ErrorCode.ParameterOutOfRange);
                    }

                    if (prio == 6)
                    {
                        return Bad(ErrorCode.WriteAccessDenied);
                    }

                    o.Command(prio, v);
                }
                else if (p == PropertyIdentifier.RelinquishDefault)
                {
                    o.Set(PropertyIdentifier.RelinquishDefault, v);
                }
                else
                {
                    o.SetPresentValue(v);
                }

                break;

            case PropertyIdentifier.ObjectName:
                if (v is not BacnetValue.CharacterStringValue name)
                {
                    return Bad(ErrorCode.InvalidDataType);
                }

                if (name.Value.Value.Length == 0)
                {
                    return Bad(ErrorCode.ValueOutOfRange);
                }

                if (_objects.Any(x => x != o && x.Name == name.Value.Value))
                {
                    return Bad(ErrorCode.DuplicateName);
                }

                o.Set(p, v);
                _databaseRevision++;
                break;

            case PropertyIdentifier.Description or PropertyIdentifier.Location:
                if (v is not BacnetValue.CharacterStringValue)
                {
                    return Bad(ErrorCode.InvalidDataType);
                }

                o.Set(p, v);
                break;

            case PropertyIdentifier.OutOfService or PropertyIdentifier.Enable:
                if (v is not BacnetValue.BooleanValue b)
                {
                    return Bad(ErrorCode.InvalidDataType);
                }

                o.Set(p, v);
                if (p == PropertyIdentifier.Enable && o.Trend is { } trend)
                {
                    trend.Enabled = b.Value;
                }

                if (p == PropertyIdentifier.Enable && o.Audit is { } audit)
                {
                    audit.Enabled = b.Value;
                }

                break;

            case PropertyIdentifier.CovIncrement:
                if (v is not BacnetValue.RealValue inc)
                {
                    return Bad(ErrorCode.InvalidDataType);
                }

                if (inc.Value < 0 || float.IsNaN(inc.Value))
                {
                    return Bad(ErrorCode.ValueOutOfRange);
                }

                o.Set(p, v);
                break;

            case PropertyIdentifier.FileSize or PropertyIdentifier.RecordCount when o.File is { } file:
                if (v is not BacnetValue.UnsignedValue size)
                {
                    return Bad(ErrorCode.InvalidDataType);
                }

                if (!FileWritable(o))
                {
                    return new BacnetError(ErrorClass.Services, ErrorCode.FileAccessDenied);
                }

                if (size.Value > 16 * 1024 * 1024)
                {
                    return Bad(ErrorCode.ValueOutOfRange);
                }

                file.Resize((int)size.Value);
                _backupActivity = DateTime.UtcNow;
                break;

            case PropertyIdentifier.RecordCount:
                if (v is not BacnetValue.UnsignedValue { Value: 0 })
                {
                    return v is BacnetValue.UnsignedValue ? Bad(ErrorCode.ValueOutOfRange) : Bad(ErrorCode.InvalidDataType);
                }

                o.Trend?.Clear();
                o.Audit?.Clear();
                break;

            case PropertyIdentifier.LogInterval or PropertyIdentifier.ApduTimeout or PropertyIdentifier.NumberOfApduRetries:
                if (v is not BacnetValue.UnsignedValue u)
                {
                    return Bad(ErrorCode.InvalidDataType);
                }

                o.Set(p, v);
                if (p == PropertyIdentifier.LogInterval && o.Trend is { } t)
                {
                    t.Interval = TimeSpan.FromMilliseconds(Math.Max(u.Value, 10) * 10);
                }

                break;

            default:
                o.Set(p, value);
                break;
        }

        // Any property can be monitored with SubscribeCOVProperty.
        _ = Task.Run(() => CheckCov(o), CancellationToken.None);

        if (!_scheduling)
        {
            _written.Add(new PropertyWrite(o.Id, p, value, priority));
        }

        return null;
    }

    /// <summary>
    /// Write a schedule or calendar property: the whole value, or one element of Weekly_Schedule / Exception_Schedule.
    /// The value must decode as the property's datatype; Weekly_Schedule keeps its 7 days, Effective_Period is one range.
    /// </summary>
    private BacnetError? WriteConstructed(SimObject o, PropertyIdentifier p, uint? index, IReadOnlyList<BacnetValue> value, byte? priority)
    {
        BacnetError Bad(ErrorCode code) => new(ErrorClass.Property, code);
        var isArray = p is PropertyIdentifier.WeeklySchedule or PropertyIdentifier.ExceptionSchedule;
        if (index is not null && !isArray)
        {
            return Behaviour.NotAnArray;
        }

        if (index == 0)
        {
            return Behaviour.WriteDenied;
        }

        var decoded = PropertyDatatypes.Decode(p, index, value, o.Type);
        if (decoded.Value is not { Datatype: { } datatype } typed)
        {
            return Bad(ErrorCode.InvalidDataType);
        }

        var items = typed.Items.ToList();
        if (index is { } i)
        {
            var current = PropertyDatatypes.Decode(p, null, o.Get(p) ?? [], o.Type).Value?.Items.ToList() ?? [];
            if (i > current.Count)
            {
                return Behaviour.InvalidArrayIndex;
            }

            current[(int)i - 1] = items[0];
            items = current;
        }

        if ((p == PropertyIdentifier.WeeklySchedule && items.Count != 7) || (p == PropertyIdentifier.EffectivePeriod && items.Count != 1))
        {
            return Bad(ErrorCode.ValueOutOfRange);
        }

        if (WriteFilter?.Invoke(new PropertyWrite(o.Id, p, value, priority)) is { } refused)
        {
            return refused;
        }

        o.Set(p, PropertyDatatypes.Encode(new TypedPropertyValue(datatype, items)));
        _schedulesRun.Remove(o.Id); // run the schedule again on the next tick, even if its value stays the same
        if (o.Type == ObjectType.Calendar)
        {
            UpdateCalendar(o);
        }

        _written.Add(new PropertyWrite(o.Id, p, value, priority));
        return null;
    }

    private void UpdateCalendar(SimObject calendar) =>
        calendar.SetPresentValue(BacnetValue.Of(CalendarMath.CalendarIsActive(calendar, DateOnly.FromDateTime(Now))));

    /// <summary>
    /// Run a Schedule: work out its Present_Value for now and, when it changes (or the schedule is new or was just
    /// rewritten), write it to every object property it references in this device at Priority_For_Writing.
    /// References to other devices are not written (logged once).
    /// </summary>
    private void RunSchedule(SimObject schedule)
    {
        var value = ScheduleMath.Evaluate(schedule, Now, id => _byId.GetValueOrDefault(id) is { Type: ObjectType.Calendar } c ? c : null);
        var current = schedule.Get(PropertyIdentifier.PresentValue) is [var pv] ? pv : null;
        if (Equals(current, value) && _schedulesRun.Contains(schedule.Id))
        {
            return;
        }

        _schedulesRun.Add(schedule.Id);
        schedule.SetPresentValue(value);
        var priority = schedule.Get(PropertyIdentifier.PriorityForWriting) is [BacnetValue.UnsignedValue { Value: >= 1 and <= 16 } u] ? (byte)u.Value : (byte)16;
        _scheduling = true;
        try
        {
            foreach (var r in CalendarMath.Typed<DeviceObjectPropertyReference>(schedule, PropertyIdentifier.ListOfObjectPropertyReferences))
            {
                if (r.DeviceId is { } device && device != Id)
                {
                    if (_remoteTargetsLogged.Add(schedule.Id))
                    {
                        Log?.Invoke($"{schedule.Id}: references in other devices ({device}) are not written by the simulator");
                    }

                    continue;
                }

                var target = _byId.GetValueOrDefault(r.ObjectId);
                var commandable = target?.IsCommandable == true && r.Property == PropertyIdentifier.PresentValue;
                var error = Write(r.ObjectId, r.Property, r.ArrayIndex, [value], commandable ? priority : null);
                Log?.Invoke(error is null ? $"{schedule.Id} wrote {value} to {r.ObjectId} {BacnetNames.Of(r.Property)}{(commandable ? $" at priority {priority}" : "")}"
                    : $"{schedule.Id} could not write {value} to {r.ObjectId} {BacnetNames.Of(r.Property)}: {error}");
            }
        }
        finally
        {
            _scheduling = false;
        }
    }

    private static ErrorCode? CheckPresentValue(SimObject o, BacnetValue v) => o.Type switch
    {
        ObjectType.AnalogInput or ObjectType.AnalogOutput or ObjectType.AnalogValue =>
            v is BacnetValue.RealValue r
                ? (float.IsNaN(r.Value)
                    || (o.Get(PropertyIdentifier.MinPresValue) is [BacnetValue.RealValue min] && r.Value < min.Value)
                    || (o.Get(PropertyIdentifier.MaxPresValue) is [BacnetValue.RealValue max] && r.Value > max.Value) ? ErrorCode.ValueOutOfRange : null)
                : ErrorCode.InvalidDataType,
        ObjectType.BinaryInput or ObjectType.BinaryOutput or ObjectType.BinaryValue =>
            v is BacnetValue.EnumeratedValue e ? (e.Value > 1 ? ErrorCode.ValueOutOfRange : null) : ErrorCode.InvalidDataType,
        ObjectType.MultiStateInput or ObjectType.MultiStateOutput or ObjectType.MultiStateValue =>
            v is BacnetValue.UnsignedValue u
                ? (u.Value < 1 || (o.Get(PropertyIdentifier.NumberOfStates) is [BacnetValue.UnsignedValue n] && u.Value > n.Value) ? ErrorCode.ValueOutOfRange : null)
                : ErrorCode.InvalidDataType,
        _ => null,
    };

    // ---- COV ------------------------------------------------------------------------------------

    private sealed class CovSubscription(BacnetAddress subscriber, uint processId, ObjectIdentifier obj, bool confirmed, DateTime? expires, PropertyReference? property = null, float? increment = null)
    {
        /// <summary>The monitored property (SubscribeCOVProperty); null for SubscribeCOV (Present_Value and Status_Flags).</summary>
        public PropertyReference? Property { get; } = property;

        /// <summary>The subscriber's COV increment (SubscribeCOVProperty, REAL properties only).</summary>
        public float? Increment { get; set; } = increment;

        /// <summary>The last value sent, encoded, for properties that are not a single number.</summary>
        public string? LastEncoded { get; set; }

        /// <summary>The SubscribeCOVPropertyMultiple subscription this property belongs to.</summary>
        public CovGroup? Group { get; set; }

        /// <summary>Send the time of change with the value (SubscribeCOVPropertyMultiple).</summary>
        public bool Timestamped { get; set; }

        /// <summary>A change waits in <see cref="Group"/> to be sent; when it was seen.</summary>
        public DateTime? ChangedAt { get; set; }

        public BacnetAddress Subscriber { get; } = subscriber;

        public uint ProcessId { get; } = processId;

        public ObjectIdentifier Object { get; } = obj;

        public bool Confirmed { get; set; } = confirmed;

        public DateTime? Expires { get; set; } = expires;

        public double? LastValue { get; set; }

        public BacnetValue? LastFlags { get; set; }
    }

    private bool SupportsCov(SimObject o) => Behaviour.CovObjectTypes is { } types ? types.Contains(o.Type) : o.Type is ObjectType.AnalogInput or ObjectType.AnalogOutput or ObjectType.AnalogValue
        or ObjectType.BinaryInput or ObjectType.BinaryOutput or ObjectType.BinaryValue
        or ObjectType.MultiStateInput or ObjectType.MultiStateOutput or ObjectType.MultiStateValue;

    private ServerReply SubscribeCov(BacnetAddress source, SubscribeCovRequest req)
    {
        if (_byId.GetValueOrDefault(req.MonitoredObject) is not { } o)
        {
            return Error(Behaviour.UnknownObject.Class, Behaviour.UnknownObject.Code);
        }

        if (!SupportsCov(o))
        {
            return Error(Behaviour.CovNotSupported.Class, Behaviour.CovNotSupported.Code);
        }

        return Subscribe(source, req, o, null, null);
    }

    /// <summary>
    /// SubscribeCOVProperty [135 §13.15]: any readable property (an array element too); notifications carry the
    /// property and Status_Flags. REAL values notify when they move by the subscriber's COV_Increment (else the
    /// object's for Present_Value, else any change); other values on any change; Status_Flags changes always.
    /// </summary>
    private ServerReply SubscribeCovProperty(BacnetAddress source, SubscribeCovPropertyRequest req)
    {
        if (_byId.GetValueOrDefault(req.MonitoredObject) is not { } o)
        {
            return Error(Behaviour.UnknownObject.Class, Behaviour.UnknownObject.Code);
        }

        var p = req.MonitoredProperty;
        if (p.Property is PropertyIdentifier.All or PropertyIdentifier.Required or PropertyIdentifier.Optional)
        {
            return Error(ErrorClass.Services, ErrorCode.NotCovProperty);
        }

        if (!req.IsCancellation && Read(o.Id, p.Property, p.ArrayIndex) is { Error: { } bad })
        {
            return new ServerReply.ErrorReply(ServiceCodec.Encode(bad));
        }

        if (req.CovIncrement is < 0 or float.NaN)
        {
            return Error(ErrorClass.Property, ErrorCode.ValueOutOfRange);
        }

        return Subscribe(source, new SubscribeCovRequest(req.SubscriberProcessId, req.MonitoredObject, req.IssueConfirmedNotifications, req.Lifetime), o, p, req.CovIncrement);
    }

    private ServerReply Subscribe(BacnetAddress source, SubscribeCovRequest req, SimObject o, PropertyReference? property, float? increment)
    {
        var what = property is { } pr ? $"{o.Id} {BacnetNames.Of(pr.Property)}{(pr.ArrayIndex is { } i ? $"[{i}]" : "")}" : o.Id.ToString();
        var key = (source, req.SubscriberProcessId, req.MonitoredObject, property, false);
        if (req.IssueConfirmedNotifications is null && req.Lifetime is null)
        {
            _cov.Remove(key);
            Log?.Invoke($"COV cancelled: {what} for {source} process {req.SubscriberProcessId}");
            return new ServerReply.Simple();
        }

        // Limits recorded from the real device.
        if (req.Lifetime is null or 0 && Behaviour.CovIndefinite is { } indefinite)
        {
            return indefinite.ToServerReply();
        }

        if (req.Lifetime is { } life && Behaviour.MaxCovLifetime is { } max && life > max)
        {
            return Behaviour.CovLifetimeTooLong.ToServerReply();
        }

        if (req.IssueConfirmedNotifications == true && Behaviour.CovConfirmed is { } confirmed)
        {
            return confirmed.ToServerReply();
        }

        DateTime? expires = req.Lifetime is null or 0 ? null : DateTime.UtcNow.AddSeconds(req.Lifetime.Value);
        if (_cov.TryGetValue(key, out var existing))
        {
            existing.Confirmed = req.IssueConfirmedNotifications ?? false;
            existing.Expires = expires;
            existing.Increment = increment;
        }
        else
        {
            if (_cov.Count >= Options.MaxCovSubscriptions)
            {
                return Error(Behaviour.CovFull.Class, Behaviour.CovFull.Code);
            }

            _cov[key] = new CovSubscription(source, req.SubscriberProcessId, o.Id, req.IssueConfirmedNotifications ?? false, expires, property, increment);
            Log?.Invoke($"COV subscribed: {what} for {source} process {req.SubscriberProcessId}, lifetime {req.Lifetime ?? 0} s{(increment is { } inc ? $", increment {inc}" : "")}");
        }

        // The first notification follows the SimpleACK [135 §13.14.1.1]. What it will carry counts as sent from
        // now, so a tick in between does not send a second one.
        var sub = _cov[key];
        _ = Snapshot(o, sub);
        _ = Task.Run(
            async () =>
            {
                await Task.Delay(20).ConfigureAwait(false);
                await NotifyAsync(o, sub).ConfigureAwait(false);
            },
            CancellationToken.None);
        return new ServerReply.Simple();
    }

    private void CheckCov(SimObject o)
    {
        List<CovSubscription> due;
        lock (_gate)
        {
            var flags = o.Get(PropertyIdentifier.StatusFlags) is [var f, ..] ? f : null;
            var increment = o.Get(PropertyIdentifier.CovIncrement) is [BacnetValue.RealValue inc] ? inc.Value : 0;
            // SubscribeCOVPropertyMultiple reports only the properties asked for, not Status_Flags; its changes wait
            // in their group for Max_Notification_Delay.
            due = [.. _cov.Values.Where(s => s.Object == o.Id && s.ChangedAt is null && ((s.Group is null && !Equals(flags, s.LastFlags)) || Moved(o, s, increment)))];
            foreach (var s in due.Where(s => s.Group is not null))
            {
                s.ChangedAt = DateTime.Now;
                s.Group!.FirstPending ??= DateTime.UtcNow;
            }

            due.RemoveAll(s => s.Group is not null);
        }

        FlushCovGroups();

        foreach (var s in due)
        {
            _ = NotifyAsync(o, s);
        }
    }

    /// <summary>Has the monitored value changed enough to notify? Called under the lock.</summary>
    private bool Moved(SimObject o, CovSubscription s, float objectIncrement)
    {
        if (s.Property is not { } p)
        {
            return o.PresentNumber is { } v && (s.LastValue is not { } last || (objectIncrement > 0 ? Math.Abs(v - last) >= objectIncrement : v != last));
        }

        var value = Read(o.Id, p.Property, p.ArrayIndex).Value ?? [];
        if (value is [BacnetValue.RealValue real])
        {
            var limit = s.Increment ?? (p.Property == PropertyIdentifier.PresentValue && p.ArrayIndex is null ? objectIncrement : 0);
            return s.LastValue is not { } last || (limit > 0 ? Math.Abs(real.Value - last) >= limit : real.Value != last);
        }

        return Encoded(value) != s.LastEncoded;
    }

    private static string Encoded(IReadOnlyList<BacnetValue> values)
    {
        var w = new Protocol.Encoding.BacnetWriter();
        foreach (var v in values)
        {
            w.WriteValue(v);
        }

        return Convert.ToHexString(w.ToArray());
    }

    private async Task NotifyAsync(SimObject o, CovSubscription s)
    {
        if (Communication != EnableDisable.Enable || IsOffline)
        {
            return;
        }

        List<PropertyValue> values;
        uint remaining;
        lock (_gate)
        {
            remaining = s.Expires is { } e ? (uint)Math.Max(0, (e - DateTime.UtcNow).TotalSeconds) : 0;
            values = Snapshot(o, s);
        }

        var body = ServiceCodec.Encode(new CovNotification(s.ProcessId, Id, o.Id, remaining, values));
        Interlocked.Increment(ref _covNotificationsSent);
        if (s.Confirmed)
        {
            // No retries: the simulator only checks that the subscriber gets a confirmed notification.
            var id = unchecked(_nextInvokeId++);
            await _network.SendApduAsync(s.Subscriber, ConfirmedRequestPdu.Create(id, ConfirmedService.ConfirmedCovNotification, body, _server.Options.MaxApduAccepted), true).ConfigureAwait(false);
        }
        else
        {
            await SendUnconfirmedAsync(s.Subscriber, UnconfirmedService.UnconfirmedCovNotification, body).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// What a notification for <paramref name="s"/> carries now, recorded as last sent. Called under the lock.
    /// SubscribeCOV: Present_Value and Status_Flags; SubscribeCOVProperty: the property, then Status_Flags if the
    /// object has them [135 §13.15.1].
    /// </summary>
    private List<PropertyValue> Snapshot(SimObject o, CovSubscription s)
    {
        var flags = o.Get(PropertyIdentifier.StatusFlags);
        s.LastFlags = flags is [var f, ..] ? f : null;
        if (s.Property is not { } p)
        {
            s.LastValue = o.PresentNumber;
            return [new PropertyValue(PropertyIdentifier.PresentValue, null, o.Get(PropertyIdentifier.PresentValue) ?? [BacnetValue.Null]), new PropertyValue(PropertyIdentifier.StatusFlags, null, flags ?? [])];
        }

        var value = Read(o.Id, p.Property, p.ArrayIndex).Value ?? [];
        s.LastValue = value is [BacnetValue.RealValue real] ? real.Value : null;
        s.LastEncoded = Encoded(value);
        List<PropertyValue> values = [new PropertyValue(p.Property, p.ArrayIndex, value)];
        if (flags is not null && p.Property != PropertyIdentifier.StatusFlags)
        {
            values.Add(new PropertyValue(PropertyIdentifier.StatusFlags, null, flags));
        }

        return values;
    }

    // ---- ReadRange ------------------------------------------------------------------------------

    private ServerReply ReadRange(ConfirmedRequest request, ReadRangeRequest req)
    {
        if (_byId.GetValueOrDefault(req.ObjectId) is not { } o)
        {
            return Error(ErrorClass.Object, ErrorCode.UnknownObject);
        }

        if (o.Audit is { } audit && req.Property == PropertyIdentifier.LogBuffer)
        {
            return req.ArrayIndex is not null ? Error(ErrorClass.Property, ErrorCode.PropertyIsNotAnArray) : ReadAuditRange(request, req, audit);
        }

        if (o.Trend is not { } trend || req.Property != PropertyIdentifier.LogBuffer)
        {
            return o.Has(req.Property) ? Error(ErrorClass.Property, ErrorCode.PropertyIsNotAList) : Error(ErrorClass.Property, ErrorCode.UnknownProperty);
        }

        if (req.ArrayIndex is not null)
        {
            return Error(ErrorClass.Property, ErrorCode.PropertyIsNotAnArray);
        }

        return RangeReply(request, req, [.. trend.Records.Select(x => ((ulong)x.Sequence, x.Time, (object)x.Record))], PropertyDatatypes.Find(PropertyIdentifier.LogBuffer, ObjectType.TrendLog)!);
    }

    /// <summary>The ReadRange-ACK for a log buffer: the whole list, or by position, sequence number or time, cut to what fits.</summary>
    private ServerReply RangeReply(ConfirmedRequest request, ReadRangeRequest req, List<(ulong Sequence, DateTime Time, object Record)> all, PropertyDatatype datatype)
    {
        IEnumerable<(ulong Sequence, DateTime Time, object Record)> pick;
        var withSequence = false;
        switch (req.Range)
        {
            case null:
                pick = all;
                break;
            case { Kind: ReadRangeRequest.RangeKind.ByPosition, Count: var n, Reference: var r }:
                var start = n > 0 ? (int)r - 1 : (int)r + n;
                pick = r < 1 || r > all.Count ? [] : all.Skip(Math.Max(start, 0)).Take(n > 0 ? n : (int)r - Math.Max(start, 0));
                break;
            case { Kind: ReadRangeRequest.RangeKind.BySequenceNumber, Count: var n, Reference: var r }:
                withSequence = true;
                pick = n > 0 ? all.Where(x => x.Sequence >= r).Take(n) : all.Where(x => x.Sequence <= r).TakeLast(-n);
                break;
            case { Kind: ReadRangeRequest.RangeKind.ByTime, Count: var n, ReferenceTime: { } t }:
                withSequence = true;
                var at = t.Date.ToDate() is { } d ? d.ToDateTime(new TimeOnly(t.Time.Hour, t.Time.Minute, t.Time.Second)) : DateTime.MinValue;
                pick = n > 0 ? all.Where(x => x.Time > at).Take(n) : all.Where(x => x.Time < at).TakeLast(-n);
                break;
            default:
                return new ServerReply.Reject(RejectReason.InvalidParameterDataType);
        }

        var items = pick.ToList();

        // Return what fits the client's limits; MORE_ITEMS tells it to ask again.
        var capacity = (request.SegmentedResponseAccepted && Options.Segmentation is Segmentation.SegmentedBoth or Segmentation.SegmentedTransmit
            ? Math.Min(request.ClientMaxSegments ?? 64, 64) * (Math.Min(request.ClientMaxApdu, _server.Options.MaxApduAccepted) - 5)
            : Math.Min(request.ClientMaxApdu, _server.Options.MaxApduAccepted) - 3) - 40;
        while (true)
        {
            var data = PropertyDatatypes.Encode(new TypedPropertyValue(datatype, [.. items.Select(x => x.Record)]));
            var first = items.Count > 0 && all.Count > 0 && items[0].Sequence == all[0].Sequence;
            var last = items.Count > 0 && all.Count > 0 && items[^1].Sequence == all[^1].Sequence;
            var more = items.Count < pick.Count();
            var ack = new ReadRangeAck(req.ObjectId, req.Property, null, new BacnetBitString([first, last, more]), (uint)items.Count, data,
                withSequence && items.Count > 0 ? (uint)items[0].Sequence : null);
            var encoded = ServiceCodec.Encode(ack);
            if (encoded.Length <= capacity || items.Count == 0)
            {
                return new ServerReply.Complex(encoded);
            }

            items = req.Range is { Count: < 0 } ? items.Skip(items.Count - (items.Count * 3 / 4)).ToList() : items.Take(items.Count * 3 / 4).ToList();
        }
    }

    // ---- DeviceCommunicationControl / ReinitializeDevice -----------------------------------------

    private bool PasswordOk(BacnetCharacterString? given) => Options.Password is not { } expected || given?.Value == expected;

    private ServerReply CommunicationControl(DeviceCommunicationControlRequest req)
    {
        if (!PasswordOk(req.Password))
        {
            return Error(ErrorClass.Security, ErrorCode.PasswordFailure);
        }

        Communication = req.EnableDisable;
        _dccUntil = req.EnableDisable != EnableDisable.Enable && req.DurationMinutes is { } m and > 0 ? DateTime.UtcNow.AddMinutes(m) : null;
        Log?.Invoke($"Communication {BacnetNames.Of(req.EnableDisable)}" + (req.DurationMinutes is { } d ? $" for {d} min" : ""));
        return new ServerReply.Simple();
    }

    private ServerReply Reinitialize(ReinitializeDeviceRequest req)
    {
        if (!PasswordOk(req.Password))
        {
            return Error(ErrorClass.Security, ErrorCode.PasswordFailure);
        }

        if (req.State is ReinitializedState.Coldstart or ReinitializedState.Warmstart)
        {
            return new ServerReply.Simple();
        }

        if (!Device.Has(PropertyIdentifier.BackupAndRestoreState) || req.State is ReinitializedState.ActivateChanges)
        {
            return Error(ErrorClass.Services, ErrorCode.OptionalFunctionalityNotSupported);
        }

        return BackupStep(req.State);
    }

    // ---- File objects, backup and restore [135 §14, §19.1] --------------------------------------

    /// <summary>Backup_And_Restore_State [135 §12.11.47].</summary>
    private enum BackupState : uint
    {
        Idle = 0,
        PreparingForBackup = 1,
        PreparingForRestore = 2,
        PerformingABackup = 3,
        PerformingARestore = 4,
    }

    /// <summary>Raised when a restore ends (true) or is aborted or times out (false).</summary>
    public event Action<bool>? RestoreFinished;

    private void AddBackupProperties()
    {
        Device.Computed(PropertyIdentifier.ConfigurationFiles, () => [.. _objects.Where(o => o.File is not null).Select(o => (BacnetValue)new BacnetValue.ObjectIdValue(o.Id))]);
        Device.Computed(PropertyIdentifier.BackupAndRestoreState, () => [BacnetValue.Enumerated((uint)_backup)]);
        Device.Set(PropertyIdentifier.BackupFailureTimeout, BacnetValue.Unsigned(60), writable: true);
        Device.Set(PropertyIdentifier.BackupPreparationTime, BacnetValue.Unsigned(0));
        Device.Set(PropertyIdentifier.RestorePreparationTime, BacnetValue.Unsigned(0));
        Device.Set(PropertyIdentifier.RestoreCompletionTime, BacnetValue.Unsigned(0));
    }

    /// <summary>
    /// The device side of backup and restore [135 §19.1]: start-backup and start-restore move to performing-a-backup /
    /// -restore (no preparation time), end-backup and end-restore back to idle; abort-restore puts the files back as
    /// they were. Starting while another one runs gives device/configuration-in-progress.
    /// </summary>
    private ServerReply BackupStep(ReinitializedState step)
    {
        var denied = Error(ErrorClass.Services, ErrorCode.ServiceRequestDenied);
        switch (step)
        {
            case ReinitializedState.StartBackup or ReinitializedState.StartRestore:
                if (_backup != BackupState.Idle)
                {
                    return Error(ErrorClass.Device, ErrorCode.ConfigurationInProgress);
                }

                _backup = step == ReinitializedState.StartBackup ? BackupState.PerformingABackup : BackupState.PerformingARestore;
                _beforeRestore = step == ReinitializedState.StartRestore ? _objects.Where(o => o.File is not null).ToDictionary(o => o.Id, o => o.File!.Copy()) : null;
                Log?.Invoke(step == ReinitializedState.StartBackup ? "Backup started" : "Restore started");
                break;

            case ReinitializedState.EndBackup:
                if (_backup != BackupState.PerformingABackup)
                {
                    return denied;
                }

                _backup = BackupState.Idle;
                Log?.Invoke("Backup ended");
                break;

            case ReinitializedState.EndRestore or ReinitializedState.AbortRestore:
                if (_backup != BackupState.PerformingARestore)
                {
                    return denied;
                }

                EndRestore(step == ReinitializedState.EndRestore, step == ReinitializedState.EndRestore ? "Restore ended: the configuration files are in use" : "Restore aborted: files put back");
                break;
        }

        _backupActivity = DateTime.UtcNow;
        return new ServerReply.Simple();
    }

    private void EndRestore(bool done, string why)
    {
        if (!done && _beforeRestore is { } before)
        {
            foreach (var o in _objects.Where(o => before.ContainsKey(o.Id)))
            {
                var saved = before[o.Id];
                var file = o.File!;
                file.Resize(0);
                file.Write(0, saved.RecordAccess ? saved.Records : [saved.Octets]);
                file.Modified = saved.Modified;
            }
        }

        _beforeRestore = null;
        _backup = BackupState.Idle;
        _databaseRevision += done ? 1u : 0u;
        Log?.Invoke(why);
        RestoreFinished?.Invoke(done);
    }

    private (SimObject? File, ServerReply? Error) FindFile(ObjectIdentifier id)
    {
        if (_byId.GetValueOrDefault(id) is not { } o)
        {
            return (null, Error(Behaviour.UnknownObject.Class, Behaviour.UnknownObject.Code));
        }

        return o.File is null ? (null, Error(ErrorClass.Services, ErrorCode.InconsistentObjectType)) : (o, null);
    }

    private ServerReply ReadFile(AtomicReadFileRequest req)
    {
        if (FindFile(req.FileId) is not ({ } o, null))
        {
            return FindFile(req.FileId).Error!;
        }

        var file = o.File!;
        if (file.RecordAccess != req.RecordAccess)
        {
            return Error(ErrorClass.Services, ErrorCode.InvalidFileAccessMethod);
        }

        if (file.Read(req.Start, req.Count) is not { } read)
        {
            return Error(ErrorClass.Services, ErrorCode.InvalidFileStartPosition);
        }

        _backupActivity = DateTime.UtcNow;
        return new ServerReply.Complex(ServiceCodec.Encode(new AtomicReadFileAck(read.EndOfFile, req.RecordAccess, req.Start, read.Data)));
    }

    private ServerReply WriteFile(AtomicWriteFileRequest req)
    {
        if (FindFile(req.FileId) is not ({ } o, null))
        {
            return FindFile(req.FileId).Error!;
        }

        var file = o.File!;
        if (file.RecordAccess != req.RecordAccess)
        {
            return Error(ErrorClass.Services, ErrorCode.InvalidFileAccessMethod);
        }

        if (!FileWritable(o))
        {
            return Error(ErrorClass.Services, ErrorCode.FileAccessDenied);
        }

        if (file.Write(req.Start, req.Data) is not { } start)
        {
            return Error(ErrorClass.Services, ErrorCode.InvalidFileStartPosition);
        }

        o.Set(PropertyIdentifier.Archive, BacnetValue.Of(false));
        _backupActivity = DateTime.UtcNow;
        return new ServerReply.Complex(ServiceCodec.Encode(new AtomicWriteFileAck(req.RecordAccess, start)));
    }

    /// <summary>A Read_Only file takes writes only while a restore is in progress.</summary>
    private bool FileWritable(SimObject o) =>
        _backup == BackupState.PerformingARestore || o.Get(PropertyIdentifier.ReadOnly) is not [BacnetValue.BooleanValue { Value: true }];

    private async Task RestartAsync(ConfirmedRequest request)
    {
        var cold = ServiceCodec.Decode<ReinitializeDeviceRequest>(request.ServiceData).Value?.State == ReinitializedState.Coldstart;
        await Task.Delay(50).ConfigureAwait(false);
        Log?.Invoke($"{(cold ? "Cold" : "Warm")} start requested by {request.Source}: off line for {Options.RestartTime.TotalSeconds:0.#} s");
        _offlineUntil = DateTime.UtcNow + Options.RestartTime;
        lock (_gate)
        {
            Communication = EnableDisable.Enable;
            _dccUntil = null;
            Device.Set(PropertyIdentifier.LastRestartReason, BacnetValue.Enumerated(cold ? 1u : 2u));
            if (cold)
            {
                _cov.Clear();
                foreach (var o in _objects.Where(o => o.IsCommandable))
                {
                    for (var p = 1; p <= 16; p++)
                    {
                        o.Command(p, null);
                    }
                }
            }
        }

        try
        {
            await Task.Delay(Options.RestartTime, _stop.Token).ConfigureAwait(false);
            _offlineUntil = null;
            Log?.Invoke("Restarted");
            await SendIAmAsync(_stop.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
    }

    // ---- timers ---------------------------------------------------------------------------------

    private async Task TickLoopAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(Options.TickInterval);
        try
        {
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                Tick();
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    /// <summary>One timer step: functions, calendars, trend logs, schedules, alarms and events, COV lifetimes, DCC duration.</summary>
    public void Tick()
    {
        var changed = new List<SimObject>();
        List<(EventNotification Notification, List<Destination> To)> events;
        lock (_gate)
        {
            var t = _uptime.Elapsed;
            foreach (var o in _objects)
            {
                if (o.Function is { } f && !o.OutOfService)
                {
                    double x;
                    lock (_random)
                    {
                        x = f.At(t, _random);
                    }

                    BacnetValue? v = o.Type switch
                    {
                        ObjectType.AnalogInput or ObjectType.AnalogOutput or ObjectType.AnalogValue => BacnetValue.Real((float)Math.Round(x, 2)),
                        ObjectType.BinaryInput or ObjectType.BinaryOutput or ObjectType.BinaryValue => BacnetValue.Enumerated(x >= (f.Min + f.Max) / 2 ? 1u : 0u),
                        ObjectType.MultiStateInput or ObjectType.MultiStateOutput or ObjectType.MultiStateValue =>
                            BacnetValue.Unsigned((ulong)Math.Clamp(Math.Round(x), 1, o.Get(PropertyIdentifier.NumberOfStates) is [BacnetValue.UnsignedValue n] ? n.Value : 1)),
                        _ => null,
                    };
                    if (v is not null)
                    {
                        o.SetPresentValue(v);
                        changed.Add(o);
                    }
                }

                if (o.Type == ObjectType.Calendar && o.Has(PropertyIdentifier.DateList))
                {
                    UpdateCalendar(o);
                }

                if (o.Trend is { Enabled: true } trend && DateTime.Now >= trend.NextSample)
                {
                    trend.NextSample = DateTime.Now + trend.Interval;
                    Sample(trend);
                }
            }

            foreach (var o in _objects.Where(o => o.Type == ObjectType.Schedule && !o.OutOfService && o.Has(PropertyIdentifier.ListOfObjectPropertyReferences)).ToList())
            {
                RunSchedule(o);
            }

            var before = _objects.Where(Reports).Select(o => (o, StateOf(o))).ToList();
            events = EvaluateEvents();
            changed.AddRange(before.Where(x => StateOf(x.o) != x.Item2).Select(x => x.o).Where(o => !changed.Contains(o)));

            foreach (var (key, s) in _cov.Where(kv => kv.Value.Expires is { } e && e <= DateTime.UtcNow).ToList())
            {
                _cov.Remove(key);
                Log?.Invoke($"COV subscription for {s.Object} from {s.Subscriber} expired");
            }

            if (_backup != BackupState.Idle && Device.Get(PropertyIdentifier.BackupFailureTimeout) is [BacnetValue.UnsignedValue { Value: > 0 } timeout]
                && DateTime.UtcNow - _backupActivity > TimeSpan.FromSeconds(timeout.Value))
            {
                if (_backup == BackupState.PerformingARestore)
                {
                    EndRestore(false, $"Restore abandoned: nothing heard for {timeout.Value} s (Backup_Failure_Timeout); files put back");
                }
                else
                {
                    _backup = BackupState.Idle;
                    Log?.Invoke($"Backup abandoned: nothing heard for {timeout.Value} s (Backup_Failure_Timeout)");
                }
            }

            if (_dccUntil is { } until && DateTime.UtcNow >= until)
            {
                _dccUntil = null;
                Communication = EnableDisable.Enable;
                Log?.Invoke("Communication enabled again (DCC duration over)");
            }
        }

        foreach (var o in changed)
        {
            CheckCov(o);
        }

        FlushCovGroups();

        foreach (var (notification, to) in events)
        {
            Send(notification, to);
        }
    }

    private void Sample(SimTrendLog trend)
    {
        var now = Now;
        var stamp = new BacnetDateTime(BacnetDate.FromDate(DateOnly.FromDateTime(now)), new BacnetTime((byte)now.Hour, (byte)now.Minute, (byte)now.Second, (byte)(now.Millisecond / 10)));
        var source = _byId.GetValueOrDefault(trend.Source);
        var flags = source?.Get(PropertyIdentifier.StatusFlags) is [BacnetValue.BitStringValue b] ? b.Value : null;
        var record = source?.Get(trend.Property) switch
        {
            [BacnetValue.RealValue r] => new LogRecord(stamp, LogDatumKind.Real, r, null, null, flags),
            [BacnetValue.EnumeratedValue e] => new LogRecord(stamp, LogDatumKind.Enumerated, e, null, null, flags),
            [BacnetValue.UnsignedValue u] => new LogRecord(stamp, LogDatumKind.Unsigned, u, null, null, flags),
            [BacnetValue.BooleanValue bo] => new LogRecord(stamp, LogDatumKind.Boolean, bo, null, null, flags),
            _ => new LogRecord(stamp, LogDatumKind.Failure, null, new BacnetError(ErrorClass.Object, ErrorCode.UnknownObject), null, null),
        };
        trend.Add(now, record);
    }

    // ---- Device object --------------------------------------------------------------------------

    private SimObject BuildDevice(uint instance)
    {
        var o = Options;
        var d = new SimObject(new ObjectIdentifier(ObjectType.Device, instance), o.Name);
        d.Writable(PropertyIdentifier.ObjectName, PropertyIdentifier.Description, PropertyIdentifier.Location);
        d.Set(PropertyIdentifier.SystemStatus, BacnetValue.Enumerated(0), required: true);
        d.Set(PropertyIdentifier.VendorName, BacnetValue.String(o.VendorName), required: true);
        d.Set(PropertyIdentifier.VendorIdentifier, BacnetValue.Unsigned(o.VendorId), required: true);
        d.Set(PropertyIdentifier.ModelName, BacnetValue.String(o.ModelName), required: true);
        d.Set(PropertyIdentifier.SerialNumber, BacnetValue.String(o.SerialNumber));
        d.Set(PropertyIdentifier.FirmwareRevision, BacnetValue.String(o.FirmwareRevision), required: true);
        d.Set(PropertyIdentifier.ApplicationSoftwareVersion, BacnetValue.String(o.ApplicationSoftwareVersion), required: true);
        d.Set(PropertyIdentifier.Location, BacnetValue.String(o.Location));
        d.Set(PropertyIdentifier.Description, BacnetValue.String(o.Description));
        d.Set(PropertyIdentifier.ProtocolVersion, BacnetValue.Unsigned(1), required: true);
        d.Set(PropertyIdentifier.ProtocolRevision, BacnetValue.Unsigned(22), required: true);
        d.Computed(PropertyIdentifier.ProtocolServicesSupported, () =>
        {
            var audit = _objects.Any(x => x.Audit is not null);
            return [new BacnetValue.BitStringValue(new BacnetBitString(Enumerable.Range(0, 49).Select(i => ServicesExecuted.Contains(i) || (audit && AuditServices.Contains(i)))))];
        }, required: true);
        d.Computed(PropertyIdentifier.ProtocolObjectTypesSupported, () =>
        {
            var types = _objects.Select(x => (int)x.Type).ToHashSet();
            return [new BacnetValue.BitStringValue(new BacnetBitString(Enumerable.Range(0, 65).Select(types.Contains)))];
        }, required: true);
        d.Computed(PropertyIdentifier.ObjectList, () => [.. _objects.Select(x => (BacnetValue)new BacnetValue.ObjectIdValue(x.Id))], required: true);
        d.Set(PropertyIdentifier.MaxApduLengthAccepted, BacnetValue.Unsigned((ulong)Math.Min(o.MaxApduAccepted, _network.MaxApduLength)), required: true);
        d.Set(PropertyIdentifier.SegmentationSupported, BacnetValue.Enumerated((uint)o.Segmentation), required: true);
        d.Set(PropertyIdentifier.MaxSegmentsAccepted, BacnetValue.Unsigned(64));
        d.Set(PropertyIdentifier.ApduSegmentTimeout, BacnetValue.Unsigned(2000));
        d.Set(PropertyIdentifier.ApduTimeout, BacnetValue.Unsigned(3000), required: true, writable: true);
        d.Set(PropertyIdentifier.NumberOfApduRetries, BacnetValue.Unsigned(3), required: true, writable: true);
        d.Set(PropertyIdentifier.DeviceAddressBinding, [], required: true);
        d.Computed(PropertyIdentifier.DatabaseRevision, () => [BacnetValue.Unsigned(_databaseRevision)], required: true);
        d.Computed(PropertyIdentifier.LocalDate, () => [new BacnetValue.DateValue(BacnetDate.FromDate(DateOnly.FromDateTime(Now)))]);
        d.Computed(PropertyIdentifier.LocalTime, () =>
        {
            var now = Now;
            return [new BacnetValue.TimeValue(new BacnetTime((byte)now.Hour, (byte)now.Minute, (byte)now.Second, (byte)(now.Millisecond / 10)))];
        });
        d.Set(PropertyIdentifier.LastRestartReason, BacnetValue.Enumerated(0));
        return d;
    }

    public async ValueTask DisposeAsync()
    {
        _network.ApduReceived -= OnApdu;
        await _stop.CancelAsync().ConfigureAwait(false);
        if (_ticker is not null)
        {
            await _ticker.ConfigureAwait(false);
        }

        if (_whoAmI is not null)
        {
            await _whoAmI.ConfigureAwait(false);
        }

        _server.Dispose();
        await _network.DisposeAsync().ConfigureAwait(false);
        _stop.Dispose();
    }
}
