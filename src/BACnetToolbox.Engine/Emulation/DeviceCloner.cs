using System.Diagnostics;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Emulation;

public sealed record CloneOptions
{
    /// <summary>Probe the errors the device gives for an unknown object, an unknown property, an array index on a non-array and an unsupported service (read-only requests).</summary>
    public bool ProbeErrors { get; init; } = true;

    /// <summary>
    /// Find out which properties are writable by writing each one's own value back to it. These are real
    /// writes: only with the owner's permission, never on a live site without it. Off by default.
    /// </summary>
    public bool ProbeWrites { get; init; }

    /// <summary>
    /// Learn the device's COV limits: which object types take SubscribeCOV, indefinite and confirmed subscriptions,
    /// the longest lifetime, and how many subscriptions fit. These are real subscriptions (60 s lifetimes,
    /// cancelled at once): only with the owner's permission. Off by default.
    /// </summary>
    public bool ProbeCov { get; init; }

    /// <summary>Most subscriptions made while counting how many fit.</summary>
    public int MaxCovProbe { get; init; } = 256;

    /// <summary>Extra ReadProperty requests (Present_Value or Object_Name) made only to measure reply times.</summary>
    public int LatencySamples { get; init; } = 20;

    /// <summary>Most reply times kept in the profile.</summary>
    public int MaxLatencySamples { get; init; } = 200;

    /// <summary>Clone only these objects (plus the Device object); null: every object in Object_List.</summary>
    public IReadOnlySet<ObjectIdentifier>? Only { get; init; }
}

/// <summary>
/// Clones a live device into a <see cref="DeviceProfile"/>: Object_List in order, every property of every object
/// (ReadPropertyMultiple ALL, else Property_List, else a standard set), each error exactly as given, proprietary
/// values as raw octets, the I-Am settings, the errors for unknown objects/properties/services, and reply times.
/// Everything is read-only unless <see cref="CloneOptions.ProbeWrites"/> is set.
/// </summary>
public sealed class DeviceCloner(BacnetClient client)
{
    /// <summary>Properties never probed for writing: identity, lists worked out by the device, buffers.</summary>
    private static readonly HashSet<PropertyIdentifier> NeverWrite =
    [
        PropertyIdentifier.ObjectIdentifier, PropertyIdentifier.ObjectType, PropertyIdentifier.PropertyList, PropertyIdentifier.ObjectList,
        PropertyIdentifier.StructuredObjectList, PropertyIdentifier.PriorityArray, PropertyIdentifier.LogBuffer, PropertyIdentifier.RecordCount,
        PropertyIdentifier.TotalRecordCount, PropertyIdentifier.LocalDate, PropertyIdentifier.LocalTime, PropertyIdentifier.DatabaseRevision,
        PropertyIdentifier.DeviceAddressBinding, PropertyIdentifier.ActiveCovSubscriptions, PropertyIdentifier.SystemStatus,
        PropertyIdentifier.CurrentCommandPriority, PropertyIdentifier.StatusFlags, PropertyIdentifier.EventState, PropertyIdentifier.ProtocolServicesSupported,
        PropertyIdentifier.ProtocolObjectTypesSupported, PropertyIdentifier.ProtocolVersion, PropertyIdentifier.ProtocolRevision, PropertyIdentifier.VendorIdentifier,
        PropertyIdentifier.VendorName, PropertyIdentifier.ModelName, PropertyIdentifier.FirmwareRevision, PropertyIdentifier.MaxApduLengthAccepted,
        PropertyIdentifier.SegmentationSupported,
    ];

    private readonly List<double> _latency = [];
    private RecordedReply? _readAll;
    private bool _rpm = true;

    public BacnetClient Client { get; } = client;

    /// <summary>Progress in plain words ("AI:3 (12 of 140)").</summary>
    public event Action<string>? Progress;

    public async Task<DeviceProfile> CloneAsync(DiscoveredDevice device, CloneOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new CloneOptions();
        _latency.Clear();
        _readAll = null;
        _rpm = true;
        var address = device.Address;
        var deviceId = device.IAm.Device;
        var notes = new List<string>();

        var objectList = (await Client.ReadArrayAsync(address, deviceId, PropertyIdentifier.ObjectList, null, cancellationToken).ConfigureAwait(false))
            .OfType<BacnetValue.ObjectIdValue>().Select(v => v.Value).ToList();
        if (!objectList.Contains(deviceId))
        {
            objectList.Insert(0, deviceId);
            notes.Add("The device is missing from its own Object_List.");
        }

        var toRead = objectList.Where(o => o == deviceId || options.Only is null || options.Only.Contains(o)).ToList();
        var profile = new DeviceProfile
        {
            Source = new ProfileSource { Method = "clone", From = address.ToString(), Created = DateTime.UtcNow, Tool = "bactb clone", Notes = notes },
            Device = new ProfileDevice
            {
                Instance = deviceId.Instance,
                MaxApdu = (int)device.IAm.MaxApduLengthAccepted,
                Segmentation = device.IAm.Segmentation,
                VendorId = device.IAm.VendorId,
            },
        };

        for (var i = 0; i < toRead.Count; i++)
        {
            var id = toRead[i];
            Progress?.Invoke($"{id} ({i + 1} of {toRead.Count})");
            var rows = await ReadObjectAsync(address, id, cancellationToken).ConfigureAwait(false);
            profile.Objects.Add(new ProfileObject { Id = ProfileValue.FormatObject(id), Properties = [.. rows.Select(r => ProfileProperty.Of(r.Property, r.Value, r.Error))] });
        }

        // Object_List as read whole (or element by element) is the order the device gives; keep it even if RPM ALL gave a shorter answer.
        if (profile.DeviceObject is { } d && d.Find(PropertyIdentifier.ObjectList) is { } ol)
        {
            ProfileValue.Store(ol, [.. objectList.Select(o => (BacnetValue)new BacnetValue.ObjectIdValue(o))]);
            ol.Error = null;
        }

        var behaviour = new ProfileBehaviour { ReadAll = _readAll?.ToString() };
        if (options.ProbeErrors)
        {
            await ProbeErrorsAsync(address, deviceId, objectList, profile, behaviour, cancellationToken).ConfigureAwait(false);
        }

        MarkWritable(profile);
        if (options.ProbeWrites)
        {
            await ProbeWritesAsync(address, profile, cancellationToken).ConfigureAwait(false);
        }

        if (options.ProbeCov)
        {
            behaviour.Cov = await ProbeCovAsync(address, toRead, options.MaxCovProbe, notes, cancellationToken).ConfigureAwait(false);
        }

        await SampleLatencyAsync(address, profile, options.LatencySamples, cancellationToken).ConfigureAwait(false);
        behaviour.LatencyMs = [.. _latency.Take(options.MaxLatencySamples).Select(ms => Math.Round(ms, 1))];
        profile.Behaviour = behaviour;
        if (notes.Count == 0)
        {
            profile.Source.Notes = null;
        }

        return profile;
    }

    /// <summary>Every property of one object, in the device's order, each with its value or its error.</summary>
    private async Task<IReadOnlyList<ReadResult>> ReadObjectAsync(BacnetAddress address, ObjectIdentifier obj, CancellationToken ct)
    {
        if (_rpm)
        {
            try
            {
                var ack = await Client.ReadPropertyMultipleAsync(address, [new ReadAccessSpecification(obj, [new PropertyReference(PropertyIdentifier.All)])], ct).ConfigureAwait(false);
                var rows = ack.Results.SelectMany(r => r.Results).ToList();
                if (rows.Count > 0 && !rows.All(r => r.Property == PropertyIdentifier.All))
                {
                    return rows;
                }

                _readAll ??= rows.FirstOrDefault()?.Error is { } e ? RecordedReply.Of(e) : null;
            }
            catch (BacnetServiceException ex)
            {
                // Too big for one reply (abort) is not a missing ALL; a reject or error is.
                if (ex.AbortReason is not (AbortReason.SegmentationNotSupported or AbortReason.BufferOverflow or AbortReason.ApduTooLong))
                {
                    _readAll ??= RecordedReply.Of(ex);
                    if (ex.RejectReason is RejectReason.UnrecognizedService)
                    {
                        _rpm = false;
                    }
                }
            }
        }

        IReadOnlyList<PropertyIdentifier> list = DeviceExplorer.StandardProperties;
        var fromPropertyList = false;
        try
        {
            var propertyList = await Client.ReadArrayAsync(address, obj, PropertyIdentifier.PropertyList, null, ct).ConfigureAwait(false);
            if (propertyList.Count > 0)
            {
                list = [PropertyIdentifier.ObjectIdentifier, PropertyIdentifier.ObjectName, PropertyIdentifier.ObjectType, .. propertyList.OfType<BacnetValue.EnumeratedValue>().Select(v => (PropertyIdentifier)v.Value), PropertyIdentifier.PropertyList];
                fromPropertyList = true;
            }
        }
        catch (BacnetServiceException)
        {
        }

        if (!fromPropertyList && obj.Type == ObjectType.Device)
        {
            list = [.. DeviceExplorer.StandardProperties.Take(3), .. DeviceExplorer.DeviceProperties.Skip(1), PropertyIdentifier.ObjectList, PropertyIdentifier.LocalDate, PropertyIdentifier.LocalTime, .. DeviceExplorer.StandardProperties.Skip(3)];
            list = [.. list.Distinct()];
        }

        var result = new List<ReadResult>();
        foreach (var p in list)
        {
            var row = await ReadOneAsync(address, obj, p, ct).ConfigureAwait(false);
            if (fromPropertyList || row.Error is not { Code: ErrorCode.UnknownProperty })
            {
                result.Add(row);
            }
        }

        return result;
    }

    private async Task<ReadResult> ReadOneAsync(BacnetAddress address, ObjectIdentifier obj, PropertyIdentifier p, CancellationToken ct)
    {
        try
        {
            var value = await Timed(() => Client.ReadPropertyAsync(address, obj, p, null, ct)).ConfigureAwait(false);
            return new ReadResult(p, null, value, null);
        }
        catch (BacnetServiceException ex) when (ex.AbortReason is AbortReason.SegmentationNotSupported or AbortReason.BufferOverflow or AbortReason.ApduTooLong)
        {
            // Too big to send whole: an array, element by element.
            try
            {
                return new ReadResult(p, null, await Client.ReadArrayAsync(address, obj, p, null, ct).ConfigureAwait(false), null);
            }
            catch (BacnetServiceException inner) when (inner.BasicError is { } e)
            {
                return new ReadResult(p, null, null, e);
            }
        }
        catch (BacnetServiceException ex) when (ex.BasicError is { } error)
        {
            return new ReadResult(p, null, null, error);
        }
    }

    private async Task ProbeErrorsAsync(BacnetAddress address, ObjectIdentifier deviceId, List<ObjectIdentifier> objects, DeviceProfile profile, ProfileBehaviour behaviour, CancellationToken ct)
    {
        Progress?.Invoke("probing errors");
        var missing = Enumerable.Range(0, 100).Select(i => new ObjectIdentifier(ObjectType.AnalogValue, ObjectIdentifier.MaxInstance - 1 - (uint)i)).First(o => !objects.Contains(o));
        behaviour.UnknownObject = await ProbeReadAsync(address, missing, PropertyIdentifier.ObjectName, null, ct).ConfigureAwait(false);
        behaviour.UnknownProperty = await ProbeReadAsync(address, deviceId, (PropertyIdentifier)4194302, null, ct).ConfigureAwait(false);
        behaviour.NotAnArray = await ProbeReadAsync(address, deviceId, PropertyIdentifier.ObjectName, 1, ct).ConfigureAwait(false);
        if (behaviour.NotAnArray is null && await AnswersAsync(address, deviceId, PropertyIdentifier.ObjectName, 1, ct).ConfigureAwait(false))
        {
            behaviour.ScalarsAreArrays = true;
        }

        behaviour.InvalidArrayIndex = await ProbeReadAsync(address, deviceId, PropertyIdentifier.ObjectList, (uint)objects.Count + 1, ct).ConfigureAwait(false);

        // An unsupported service the device does not claim: the first of these read-only requests that it does not list.
        var pss = profile.DeviceObject?.Find(PropertyIdentifier.ProtocolServicesSupported) is { Error: null } e && ProfileValue.Load(e) is [BacnetValue.BitStringValue bits] ? bits.Value : null;
        if (pss is not null)
        {
            var services = EmulationBehaviour.ServicesFrom(pss);
            behaviour.Services = [.. services.Order().Select(s => BacnetNames.Of(s))];
            if (UnclaimedProbes.FirstOrDefault(x => !services.Contains(x.Service)) is { Service: not 0 } probe)
            {
                try
                {
                    await Timed(() => Client.SendConfirmedAsync(address, probe.Service, probe.Body, ct)).ConfigureAwait(false);
                    profile.Source!.Notes!.Add($"{BacnetNames.Of(probe.Service)} is answered although Protocol_Services_Supported does not list it.");
                }
                catch (BacnetServiceException ex)
                {
                    behaviour.UnsupportedService = RecordedReply.Of(ex).ToString();
                }
                catch (TimeoutException)
                {
                    behaviour.UnsupportedService = "none";
                }
            }
        }
    }

    /// <summary>
    /// Requests that read only, for finding how a device refuses a service it does not have: GetAlarmSummary (no
    /// parameters), GetEnrollmentSummary with acknowledgment filter "all", then AuditLogQuery for one record of
    /// audit-log,1 by target device (any).
    /// </summary>
    private static readonly (ConfirmedService Service, byte[] Body)[] UnclaimedProbes =
    [
        (ConfirmedService.GetAlarmSummary, []),
        (ConfirmedService.GetEnrollmentSummary, [0x09, 0x00]),
        (ConfirmedService.AuditLogQuery, [0x0C, 0x0F, 0x40, 0x00, 0x01, 0x1E, 0x0E, 0x0C, 0x02, 0x3F, 0xFF, 0xFF, 0x0F, 0x1F, 0x39, 0x01]),
    ];

    private async Task<string?> ProbeReadAsync(BacnetAddress address, ObjectIdentifier obj, PropertyIdentifier p, uint? index, CancellationToken ct)
    {
        try
        {
            await Timed(() => Client.ReadPropertyAsync(address, obj, p, index, ct)).ConfigureAwait(false);
            return null;
        }
        catch (BacnetServiceException ex) when (ex.BasicError is { } e)
        {
            return ProfileValue.FormatError(e);
        }
        catch (BacnetServiceException)
        {
            return null;
        }
        catch (TimeoutException)
        {
            return null;
        }
    }

    private async Task<bool> AnswersAsync(BacnetAddress address, ObjectIdentifier obj, PropertyIdentifier p, uint? index, CancellationToken ct)
    {
        try
        {
            await Timed(() => Client.ReadPropertyAsync(address, obj, p, index, ct)).ConfigureAwait(false);
            return true;
        }
        catch (Exception ex) when (ex is BacnetServiceException or TimeoutException)
        {
            return false;
        }
    }

    /// <summary>Without write probing: commandable Present_Value (implied) and Out_Of_Service are writable, as on most devices.</summary>
    private static void MarkWritable(DeviceProfile profile)
    {
        foreach (var o in profile.Objects)
        {
            if (o.Find(PropertyIdentifier.OutOfService) is { Error: null } oos)
            {
                oos.Writable = true;
            }
        }
    }

    private async Task ProbeWritesAsync(BacnetAddress address, DeviceProfile profile, CancellationToken ct)
    {
        foreach (var o in profile.Objects)
        {
            var id = o.ObjectId;
            Progress?.Invoke($"write probe {id}");
            var commandable = o.Find(PropertyIdentifier.PriorityArray) is { Error: null };
            foreach (var e in o.Properties)
            {
                var p = e.Id;
                if (e.Error is not null || NeverWrite.Contains(p) || (commandable && p == PropertyIdentifier.PresentValue))
                {
                    continue;
                }

                try
                {
                    await Timed(() => Client.WritePropertyAsync(address, id, p, ProfileValue.Load(e), null, null, ct)).ConfigureAwait(false);
                    e.Writable = true;
                    e.WriteError = null;
                }
                catch (BacnetServiceException ex) when (ex.BasicError is { } error)
                {
                    e.Writable = false;
                    e.WriteError = ProfileValue.FormatError(error);
                }
                catch (BacnetServiceException)
                {
                    e.Writable = false;
                }
            }
        }
    }

    // ---- COV limits -----------------------------------------------------------------------------

    /// <summary>Subscriber process ids of the probe (any value works; these are easy to spot in a capture).</summary>
    private const uint CovProbeProcess = 0xB7C0_0000;

    private static readonly uint[] CovLifetimes = [3600, 28800, 86400, 604800];

    private async Task<ProfileCov?> ProbeCovAsync(BacnetAddress address, List<ObjectIdentifier> objects, int maxProbe, List<string> notes, CancellationToken ct)
    {
        // The probe's confirmed subscription brings ConfirmedCOVNotifications: acknowledge them (some devices fail
        // badly on a Reject).
        void Ack(ApduReceived e)
        {
            if (e.Apdu is ConfirmedRequestPdu { Service: ConfirmedService.ConfirmedCovNotification, Segmented: false } c
                && ServiceCodec.Decode<CovNotification>(c.ServiceData).Value is { } n && n.SubscriberProcessId >= CovProbeProcess)
            {
                _ = Client.Network.SendApduAsync(e.Source, new SimpleAckPdu(c.InvokeId, c.Service), false, cancellationToken: CancellationToken.None).AsTask();
            }
        }

        Client.ConfirmedRequestReceived += Ack;
        try
        {
            return await ProbeCovCoreAsync(address, objects, maxProbe, notes, ct).ConfigureAwait(false);
        }
        catch (CovProbeStopped stopped)
        {
            notes.Add($"COV probe stopped: the device stopped answering {stopped.Message}. COV limits not recorded.");
            return null;
        }
        finally
        {
            Client.ConfirmedRequestReceived -= Ack;
        }
    }

    private sealed class CovProbeStopped(string message) : Exception(message);

    private async Task<ProfileCov?> ProbeCovCoreAsync(BacnetAddress address, List<ObjectIdentifier> objects, int maxProbe, List<string> notes, CancellationToken ct)
    {
        var cov = new ProfileCov { ObjectTypes = [] };
        ObjectIdentifier? target = null;

        // One object of each type.
        foreach (var o in objects.Where(o => o.Type != ObjectType.Device).GroupBy(o => o.Type).Select(g => g.First()))
        {
            Progress?.Invoke($"COV probe {o}");
            var reply = await SubscribeAsync(address, o, CovProbeProcess, false, 60, ct).ConfigureAwait(false);
            if (reply is null)
            {
                cov.ObjectTypes.Add(BacnetNames.Of(o.Type));
                target ??= o;
                await CancelAsync(address, o, CovProbeProcess, ct).ConfigureAwait(false);
            }
            else if (reply.Kind == RecordedReplyKind.Error)
            {
                cov.NotSupported ??= $"{BacnetNames.Of(reply.ErrorClass)}:{BacnetNames.Of(reply.ErrorCode)}";
            }
            else
            {
                // Rejected, aborted or unanswered: the device does not do SubscribeCOV at all (see Services).
                notes.Add($"COV probe: SubscribeCOV on {ProfileValue.FormatObject(o)} gave {reply}; not probed further.");
                return null;
            }
        }

        if (target is not { } t)
        {
            notes.Add("COV probe: no object accepted SubscribeCOV.");
            return cov;
        }

        // Indefinite, confirmed, lifetimes.
        cov.Indefinite = await TryOnceAsync(t, confirmed: false, lifetime: null).ConfigureAwait(false);
        cov.Confirmed = await TryOnceAsync(t, confirmed: true, lifetime: 60).ConfigureAwait(false);
        uint? accepted = 60;
        foreach (var life in CovLifetimes)
        {
            if (await TryOnceAsync(t, confirmed: false, lifetime: life).ConfigureAwait(false) is { } refused)
            {
                cov.MaxLifetime = accepted;
                cov.LifetimeTooLong = refused;
                break;
            }

            accepted = life;
        }

        // How many fit: distinct process ids on one object until the device says no.
        var made = 0;
        try
        {
            for (; made < maxProbe; made++)
            {
                if (made % 16 == 0)
                {
                    Progress?.Invoke($"COV probe: {made} subscriptions");
                }

                var reply = await SubscribeAsync(address, t, CovProbeProcess + 1 + (uint)made, false, 60, ct).ConfigureAwait(false);
                if (reply is { Kind: RecordedReplyKind.None })
                {
                    await StillThereAsync(t, $"after {made} subscriptions").ConfigureAwait(false);
                }

                if (reply is not null)
                {
                    cov.MaxSubscriptions = made;
                    cov.Full = reply.Kind == RecordedReplyKind.Error ? $"{BacnetNames.Of(reply.ErrorClass)}:{BacnetNames.Of(reply.ErrorCode)}" : null;
                    notes.Add($"COV probe: {made} subscriptions were free when cloned (others may have been in use), then {reply}.");
                    break;
                }
            }

            if (cov.MaxSubscriptions is null)
            {
                cov.MaxSubscriptions = maxProbe;
                notes.Add($"COV probe: the device took all {maxProbe} subscriptions tried; its limit is higher.");
            }
        }
        finally
        {
            // Stop at the first cancel that is not answered: the 60 s lifetimes end the rest.
            for (var i = 0; i < made; i++)
            {
                if (!await CancelAsync(address, t, CovProbeProcess + 1 + (uint)i, CancellationToken.None).ConfigureAwait(false))
                {
                    break;
                }
            }
        }

        return cov;

        async Task<string?> TryOnceAsync(ObjectIdentifier o, bool confirmed, uint? lifetime)
        {
            var reply = await SubscribeAsync(address, o, CovProbeProcess, confirmed, lifetime, ct).ConfigureAwait(false);
            if (reply is null)
            {
                await CancelAsync(address, o, CovProbeProcess, ct).ConfigureAwait(false);
            }
            else if (reply.Kind == RecordedReplyKind.None)
            {
                await StillThereAsync(o, $"after a subscription ({(confirmed ? "confirmed" : "unconfirmed")}, lifetime {lifetime?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "indefinite"})").ConfigureAwait(false);
            }

            return reply?.ToString();
        }

        // No answer: a refusal by silence, or a device that has gone (some crash on COV). Tell them apart.
        async Task StillThereAsync(ObjectIdentifier o, string when)
        {
            if (!await AnswersAsync(address, o, PropertyIdentifier.ObjectName, null, ct).ConfigureAwait(false))
            {
                throw new CovProbeStopped(when);
            }
        }
    }

    /// <summary>SubscribeCOV; null if accepted, else the reply (error, reject, abort, none).</summary>
    private async Task<RecordedReply?> SubscribeAsync(BacnetAddress address, ObjectIdentifier o, uint process, bool confirmed, uint? lifetime, CancellationToken ct)
    {
        try
        {
            await Timed(() => Client.SendConfirmedAsync(address, ConfirmedService.SubscribeCov, ServiceCodec.Encode(new SubscribeCovRequest(process, o, confirmed, lifetime)), ct)).ConfigureAwait(false);
            return null;
        }
        catch (BacnetServiceException ex)
        {
            return RecordedReply.Of(ex);
        }
        catch (TimeoutException)
        {
            return new RecordedReply(RecordedReplyKind.None);
        }
    }

    /// <summary>Cancel a subscription; false if the device did not answer (the 60 s lifetime ends it anyway).</summary>
    private async Task<bool> CancelAsync(BacnetAddress address, ObjectIdentifier o, uint process, CancellationToken ct)
    {
        try
        {
            await Client.SendConfirmedAsync(address, ConfirmedService.SubscribeCov, ServiceCodec.Encode(new SubscribeCovRequest(process, o, null, null)), ct).ConfigureAwait(false);
            return true;
        }
        catch (BacnetServiceException)
        {
            return true;
        }
        catch (TimeoutException)
        {
            return false;
        }
    }

    private async Task SampleLatencyAsync(BacnetAddress address, DeviceProfile profile, int count, CancellationToken ct)
    {
        var targets = profile.Objects.Select(o => (o.ObjectId, P: o.Find(PropertyIdentifier.PresentValue) is { Error: null } ? PropertyIdentifier.PresentValue : PropertyIdentifier.ObjectName)).ToList();
        for (var i = 0; i < count && targets.Count > 0; i++)
        {
            var (id, p) = targets[i % targets.Count];
            try
            {
                await Timed(() => Client.ReadPropertyAsync(address, id, p, null, ct)).ConfigureAwait(false);
            }
            catch (BacnetServiceException)
            {
            }
        }
    }

    /// <summary>
    /// Run a single-reply request and keep its reply time (answers and errors alike; timeouts are not reply times).
    /// Segmented and element-by-element reads are not timed: they measure size, not the device's reply delay.
    /// </summary>
    private async Task<T> Timed<T>(Func<Task<T>> request)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            var result = await request().ConfigureAwait(false);
            _latency.Add(sw.Elapsed.TotalMilliseconds);
            return result;
        }
        catch (BacnetServiceException)
        {
            _latency.Add(sw.Elapsed.TotalMilliseconds);
            throw;
        }
    }

    private async Task Timed(Func<Task> request) => await Timed(async () =>
    {
        await request().ConfigureAwait(false);
        return 0;
    }).ConfigureAwait(false);
}
