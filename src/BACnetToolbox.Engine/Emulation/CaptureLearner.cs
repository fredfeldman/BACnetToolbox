using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Emulation;

/// <summary>What <see cref="CaptureLearner"/> made of a capture.</summary>
public sealed record LearnSummary(long Frames, long BacnetFrames, long Requests, long Replies, long Unanswered, long SegmentedReassembled, IReadOnlyList<string> Notes);

/// <summary>
/// Learns devices from a capture: pairs each confirmed request with its reply (by addresses and invoke ID,
/// reassembling segmented replies) and builds one profile per answering device with what the traffic shows
/// (I-Am settings, property values and errors, writable properties, the errors and rejects it gives, reply
/// times, Reply-Postponed use on MS/TP) plus every request/reply pair for replay. Objects are partial unless
/// a ReadPropertyMultiple ALL reply showed all their properties.
/// Link types: Ethernet (B/IP, BACnet/Ethernet), raw IPv4, Linux cooked (v1, v2), null/loopback, MS/TP.
/// </summary>
public sealed class CaptureLearner
{
    public const ushort LinkNull = 0;
    public const ushort LinkEthernet = 1;
    public const ushort LinkRaw = 101;
    public const ushort LinkLinuxSll = 113;
    public const ushort LinkMstp = 165;
    public const ushort LinkIpv4 = 228;
    public const ushort LinkLinuxSll2 = 276;

    private readonly Dictionary<(string Client, string Server, byte Invoke), Pending> _pending = [];
    private readonly Dictionary<(string Server, string Client, byte Invoke), Segments> _segments = [];
    private readonly Dictionary<string, Learned> _servers = [];
    private readonly Dictionary<string, uint> _iAmBy = [];
    private readonly List<string> _notes = [];
    private long _frames;
    private long _bacnet;
    private long _requests;
    private long _replies;
    private long _reassembled;

    /// <summary>Most replay entries kept per device.</summary>
    public int MaxReplayEntries { get; init; } = 5000;

    private sealed record Pending(DateTime Time, ConfirmedService Service, byte[] Data);

    private sealed class Segments(DateTime first)
    {
        public DateTime First { get; } = first;

        public SortedDictionary<byte, byte[]> Parts { get; } = [];
    }

    private sealed class LearnedObject(ObjectIdentifier id)
    {
        public ObjectIdentifier Id { get; } = id;

        public List<PropertyIdentifier> Order { get; } = [];

        public Dictionary<PropertyIdentifier, IReadOnlyList<BacnetValue>> Values { get; } = [];

        public Dictionary<PropertyIdentifier, BacnetError> Errors { get; } = [];

        public Dictionary<PropertyIdentifier, SortedDictionary<uint, BacnetValue>> Elements { get; } = [];

        public HashSet<PropertyIdentifier> Writable { get; } = [];

        public Dictionary<PropertyIdentifier, BacnetError> WriteErrors { get; } = [];

        public bool Complete { get; set; }

        public void Place(PropertyIdentifier p)
        {
            if (!Order.Contains(p))
            {
                Order.Add(p);
            }
        }
    }

    private sealed class Learned
    {
        public Dictionary<ObjectIdentifier, LearnedObject> Objects { get; } = [];

        public List<ObjectIdentifier> ObjectOrder { get; } = [];

        public List<double> Latency { get; } = [];

        public List<ReplayEntry> Replay { get; } = [];

        public HashSet<(string, string, string)> ReplaySeen { get; } = [];

        public IAm? IAm { get; set; }

        public uint? DeviceInstance { get; set; }

        public RecordedReply? Unsupported { get; set; }

        public string? UnknownObject { get; set; }

        public string? UnknownProperty { get; set; }

        public long Postponed { get; set; }

        public long Answers { get; set; }

        public LearnedObject Object(ObjectIdentifier id)
        {
            if (!Objects.TryGetValue(id, out var o))
            {
                Objects[id] = o = new LearnedObject(id);
                ObjectOrder.Add(id);
            }

            return o;
        }
    }

    /// <summary>Feed one captured frame.</summary>
    public void Add(DateTime time, ushort linkType, byte[] data)
    {
        _frames++;
        if (!TryExtract(linkType, data, out var src, out var dst, out var npduBytes, out var mstpType))
        {
            return;
        }

        if (mstpType == 7)
        {
            Server(src).Postponed++;
            return;
        }

        if (npduBytes.IsEmpty)
        {
            return;
        }

        var npdu = Npdu.Decode(npduBytes);
        if (!npdu.Success || npdu.Value!.IsNetworkMessage)
        {
            return;
        }

        var n = npdu.Value;
        var from = n.Source is { } s ? $"net {s.Network}:{Convert.ToHexString(s.Mac)}" : src;
        var to = n.Destination is { } d && d.Mac.Length > 0 ? $"net {d.Network}:{Convert.ToHexString(d.Mac)}" : dst;
        var apdu = Apdu.Decode(n.Payload);
        if (!apdu.Success)
        {
            return;
        }

        _bacnet++;
        switch (apdu.Value)
        {
            case UnconfirmedRequestPdu { Service: UnconfirmedService.IAm } u when ServiceCodec.Decode<IAm>(u.ServiceData).Value is { } iam:
                var learned = Server(from);
                learned.IAm = iam;
                learned.DeviceInstance = iam.Device.Instance;
                _iAmBy[from] = iam.Device.Instance;
                break;

            case ConfirmedRequestPdu { Segmented: false } req:
                _requests++;
                _pending[(from, to, req.InvokeId)] = new Pending(time, req.Service, req.ServiceData.ToArray());
                break;

            case ConfirmedRequestPdu req:
                _notes.Add($"Segmented {BacnetNames.Of(req.Service)} request from {from} not learned.");
                break;

            case ComplexAckPdu { Segmented: true } seg:
                var key = (from, to, seg.InvokeId);
                if (!_segments.TryGetValue(key, out var parts))
                {
                    _segments[key] = parts = new Segments(time);
                }

                parts.Parts[seg.SequenceNumber ?? 0] = seg.ServiceData.ToArray();
                if (!seg.MoreFollows)
                {
                    _segments.Remove(key);
                    _reassembled++;
                    Answer(from, to, seg.InvokeId, time, new ServerReply.Complex([.. parts.Parts.Values.SelectMany(p => p)]), parts.First);
                }

                break;

            case ComplexAckPdu ack:
                Answer(from, to, ack.InvokeId, time, new ServerReply.Complex(ack.ServiceData.ToArray()), null);
                break;

            case SimpleAckPdu ack:
                Answer(from, to, ack.InvokeId, time, new ServerReply.Simple(), null);
                break;

            case ErrorPdu err:
                Answer(from, to, err.InvokeId, time, new ServerReply.ErrorReply(err.ServiceData.ToArray()), null);
                break;

            case RejectPdu rej:
                Answer(from, to, rej.InvokeId, time, new ServerReply.Reject(rej.Reason), null);
                break;

            case AbortPdu { FromServer: true } abort:
                Answer(from, to, abort.InvokeId, time, new ServerReply.Abort(abort.Reason), null);
                break;
        }
    }

    private Learned Server(string key)
    {
        if (!_servers.TryGetValue(key, out var s))
        {
            _servers[key] = s = new Learned();
        }

        return s;
    }

    private void Answer(string server, string client, byte invoke, DateTime time, ServerReply reply, DateTime? firstSegment)
    {
        if (!_pending.Remove((client, server, invoke), out var request))
        {
            return;
        }

        _replies++;
        var s = Server(server);
        s.Answers++;
        var ms = ((firstSegment ?? time) - request.Time).TotalMilliseconds;
        if (ms >= 0 && firstSegment is null)
        {
            s.Latency.Add(Math.Round(ms, 1));
        }

        var entry = new ReplayEntry { Service = BacnetNames.Of(request.Service), Request = Convert.ToHexString(request.Data), Reply = ReplayTable.FormatReply(reply), LatencyMs = ms >= 0 ? Math.Round(ms, 1) : null };
        if (s.Replay.Count < MaxReplayEntries && s.ReplaySeen.Add((entry.Service, entry.Request, entry.Reply)))
        {
            s.Replay.Add(entry);
        }

        Learn(s, request, reply);
    }

    private static void Learn(Learned s, Pending request, ServerReply reply)
    {
        var data = request.Data;
        if (reply is ServerReply.Reject { Reason: RejectReason.UnrecognizedService or RejectReason.Other } reject)
        {
            s.Unsupported ??= new RecordedReply(RecordedReplyKind.Reject, RejectReason: reject.Reason);
            return;
        }

        var error = reply is ServerReply.ErrorReply e && ServiceCodec.Decode<BacnetError>(e.ServiceData).Value is { } be ? be : null;
        if (error is { Class: ErrorClass.Services, Code: ErrorCode.ServiceRequestDenied or ErrorCode.OptionalFunctionalityNotSupported })
        {
            s.Unsupported ??= RecordedReply.Of(error);
        }

        switch (request.Service)
        {
            case ConfirmedService.ReadProperty when ServiceCodec.Decode<ReadPropertyRequest>(data).Value is { } rp:
                if (reply is ServerReply.Complex c && ServiceCodec.Decode<ReadPropertyAck>(c.ServiceData).Value is { } ack)
                {
                    Value(s, ack.ObjectId, ack.Property, ack.ArrayIndex, ack.Value);
                }
                else if (error is not null)
                {
                    Error(s, rp.ObjectId, rp.Property, rp.ArrayIndex, error);
                }

                break;

            case ConfirmedService.ReadPropertyMultiple when ServiceCodec.Decode<ReadPropertyMultipleRequest>(data).Value is { } rpm:
                if (reply is ServerReply.Complex m && ServiceCodec.Decode<ReadPropertyMultipleAck>(m.ServiceData).Value is { } mack)
                {
                    foreach (var r in mack.Results)
                    {
                        var all = rpm.Specifications.Any(spec => (spec.ObjectId == r.ObjectId || spec.ObjectId.Instance == ObjectIdentifier.MaxInstance) && spec.Properties.Any(p => p.Property == PropertyIdentifier.All));
                        if (all && r.Results.Count > 0 && r.Results.All(x => x.Error is null || x.Property != PropertyIdentifier.All))
                        {
                            var o = s.Object(r.ObjectId);
                            o.Complete = true;
                            o.Order.Clear();
                        }

                        foreach (var x in r.Results)
                        {
                            if (x.Error is { } xe)
                            {
                                Error(s, r.ObjectId, x.Property, x.ArrayIndex, xe);
                            }
                            else
                            {
                                Value(s, r.ObjectId, x.Property, x.ArrayIndex, x.Value ?? []);
                            }
                        }
                    }
                }

                break;

            case ConfirmedService.WriteProperty when ServiceCodec.Decode<WritePropertyRequest>(data).Value is { } wp && wp.ArrayIndex is null:
                if (s.Objects.ContainsKey(wp.ObjectId) || reply is ServerReply.Simple)
                {
                    var o = s.Object(wp.ObjectId);
                    if (reply is ServerReply.Simple)
                    {
                        o.Writable.Add(wp.Property);
                        o.WriteErrors.Remove(wp.Property);
                        o.Place(wp.Property);
                    }
                    else if (error is { Class: ErrorClass.Property, Code: not ErrorCode.UnknownProperty })
                    {
                        o.WriteErrors[wp.Property] = error;
                    }
                }

                break;
        }
    }

    private static void Value(Learned s, ObjectIdentifier id, PropertyIdentifier p, uint? index, IReadOnlyList<BacnetValue> value)
    {
        if (id.Type == ObjectType.Device && id.Instance != ObjectIdentifier.MaxInstance)
        {
            s.DeviceInstance ??= id.Instance;
        }

        if (id.Instance == ObjectIdentifier.MaxInstance && id.Type == ObjectType.Device)
        {
            if (s.DeviceInstance is not { } inst)
            {
                return;
            }

            id = new ObjectIdentifier(ObjectType.Device, inst);
        }

        if (p is PropertyIdentifier.All or PropertyIdentifier.Required or PropertyIdentifier.Optional)
        {
            return;
        }

        var o = s.Object(id);
        o.Place(p);
        o.Errors.Remove(p);
        if (index is null)
        {
            o.Values[p] = value;
            return;
        }

        if (!o.Elements.TryGetValue(p, out var elements))
        {
            o.Elements[p] = elements = [];
        }

        if (value is [var one])
        {
            elements[index.Value] = one;
        }
    }

    private static void Error(Learned s, ObjectIdentifier id, PropertyIdentifier p, uint? index, BacnetError error)
    {
        switch (error.Code)
        {
            case ErrorCode.UnknownObject:
                s.UnknownObject ??= ProfileValue.FormatError(error);
                return;
            case ErrorCode.UnknownProperty:
                s.UnknownProperty ??= ProfileValue.FormatError(error);
                if (s.Objects.TryGetValue(id, out var known) && !known.Complete)
                {
                    known.Order.Remove(p);
                }

                return;
        }

        if (index is not null || id.Instance == ObjectIdentifier.MaxInstance || p is PropertyIdentifier.All)
        {
            return;
        }

        var o = s.Object(id);
        o.Place(p);
        o.Values.Remove(p);
        o.Errors[p] = error;
    }

    /// <summary>One profile per device that answered requests (or announced itself), named by instance.</summary>
    public IReadOnlyList<DeviceProfile> Profiles(string? from = null)
    {
        var result = new List<DeviceProfile>();
        foreach (var (key, s) in _servers)
        {
            var instance = s.DeviceInstance ?? (_iAmBy.TryGetValue(key, out var i) ? i : null);
            if (instance is null || (s.Answers == 0 && s.Objects.Count == 0))
            {
                if (s.Answers > 0)
                {
                    _notes.Add($"{s.Answers} replies from {key} not learned: the device instance never showed (no I-Am, no Device object read).");
                }

                continue;
            }

            result.Add(Build(key, s, instance.Value, from));
        }

        return [.. result.OrderBy(p => p.Device.Instance)];
    }

    private static DeviceProfile Build(string key, Learned s, uint instance, string? from)
    {
        var deviceId = new ObjectIdentifier(ObjectType.Device, instance);
        var dev = s.Object(deviceId);

        // Arrays read element by element: whole once every element up to the count was seen.
        foreach (var o in s.Objects.Values)
        {
            foreach (var (p, elements) in o.Elements)
            {
                if (!o.Values.ContainsKey(p) && elements.TryGetValue(0, out var count) && count is BacnetValue.UnsignedValue { Value: var n and > 0 }
                    && Enumerable.Range(1, (int)n).All(k => elements.ContainsKey((uint)k)))
                {
                    o.Values[p] = [.. Enumerable.Range(1, (int)n).Select(k => elements[(uint)k])];
                }
            }
        }

        // Objects named in Object_List but never read are still there (standard objects of their type).
        var order = new List<ObjectIdentifier>();
        if (dev.Values.TryGetValue(PropertyIdentifier.ObjectList, out var list))
        {
            order.AddRange(list.OfType<BacnetValue.ObjectIdValue>().Select(v => v.Value));
        }

        order.AddRange(s.ObjectOrder.Where(o => !order.Contains(o) && (o.Type != ObjectType.Device || o == deviceId)));
        if (!order.Contains(deviceId))
        {
            order.Insert(0, deviceId);
        }

        var profile = new DeviceProfile
        {
            Source = new ProfileSource
            {
                Method = "capture",
                From = from is null ? key : $"{from} ({key})",
                Created = DateTime.UtcNow,
                Tool = "bactb learn",
                Notes = [$"{s.Answers} replies learned; objects not read in full are partial and filled in from standard objects."],
            },
            Device = new ProfileDevice
            {
                Instance = instance,
                MaxApdu = s.IAm is { } iam ? (int)iam.MaxApduLengthAccepted
                    : dev.Values.TryGetValue(PropertyIdentifier.MaxApduLengthAccepted, out var ma) && ma is [BacnetValue.UnsignedValue u] ? (int)u.Value : 480,
                Segmentation = s.IAm?.Segmentation
                    ?? (dev.Values.TryGetValue(PropertyIdentifier.SegmentationSupported, out var seg) && seg is [BacnetValue.EnumeratedValue e] ? (Segmentation)e.Value : Segmentation.NoSegmentation),
                VendorId = s.IAm?.VendorId ?? (dev.Values.TryGetValue(PropertyIdentifier.VendorIdentifier, out var v) && v is [BacnetValue.UnsignedValue vid] ? (ushort)vid.Value : (ushort)0),
            },
            Behaviour = new ProfileBehaviour
            {
                UnsupportedService = s.Unsupported?.ToString(),
                UnknownObject = s.UnknownObject,
                UnknownProperty = s.UnknownProperty,
                LatencyMs = s.Latency.Count > 0 ? [.. s.Latency.Take(500)] : null,
                PostponeReplies = s.Postponed > 0 ? true : null,
            },
            Replay = s.Replay.Count > 0 ? s.Replay : null,
        };

        foreach (var id in order)
        {
            var po = new ProfileObject { Id = ProfileValue.FormatObject(id) };
            if (s.Objects.TryGetValue(id, out var o))
            {
                po.Partial = o.Complete ? null : true;
                foreach (var p in o.Order)
                {
                    var entry = o.Errors.TryGetValue(p, out var err) ? ProfileProperty.Of(p, null, err)
                        : o.Values.TryGetValue(p, out var val) ? ProfileProperty.Of(p, val, null)
                        : null;
                    if (entry is null)
                    {
                        continue; // only written, never read: value unknown
                    }

                    if (o.Writable.Contains(p))
                    {
                        entry.Writable = true;
                    }
                    else if (o.WriteErrors.TryGetValue(p, out var we))
                    {
                        entry.Writable = false;
                        entry.WriteError = ProfileValue.FormatError(we);
                    }

                    po.Properties.Add(entry);
                }
            }
            else
            {
                po.Partial = true;
            }

            profile.Objects.Add(po);
        }

        return profile;
    }

    public LearnSummary Summary() => new(_frames, _bacnet, _requests, _replies, _pending.Count, _reassembled, [.. _notes.Distinct()]);

    // ---- link layers ----------------------------------------------------------------------------

    /// <summary>Source and destination address (as text keys) and the NPDU of a frame; <paramref name="mstpType"/> is the MS/TP frame type or -1.</summary>
    internal static bool TryExtract(ushort linkType, byte[] data, out string src, out string dst, out ReadOnlyMemory<byte> npdu, out int mstpType)
    {
        src = dst = "";
        npdu = default;
        mstpType = -1;
        var span = data.AsSpan();
        switch (linkType)
        {
            case LinkMstp:
                if (data.Length < 8 || data[0] != 0x55 || data[1] != 0xFF)
                {
                    return false;
                }

                mstpType = data[2];
                src = "mstp " + data[4].ToString(CultureInfo.InvariantCulture);
                dst = "mstp " + data[3].ToString(CultureInfo.InvariantCulture);
                var len = BinaryPrimitives.ReadUInt16BigEndian(span[5..]);
                if (mstpType == 7)
                {
                    return true;
                }

                if (mstpType is not (5 or 6) || data.Length < 8 + len)
                {
                    return false;
                }

                npdu = data.AsMemory(8, len);
                return true;

            case LinkEthernet:
                if (data.Length < 14)
                {
                    return false;
                }

                var at = 12;
                var etherType = BinaryPrimitives.ReadUInt16BigEndian(span[at..]);
                if (etherType == 0x8100 && data.Length >= 18)
                {
                    at += 4;
                    etherType = BinaryPrimitives.ReadUInt16BigEndian(span[at..]);
                }

                if (etherType < 0x0600)
                {
                    // 802.3 length + 802.2 LLC 82 82 03: BACnet/Ethernet [135 §7].
                    if (data.Length < at + 5 || data[at + 2] != 0x82 || data[at + 3] != 0x82 || data[at + 4] != 0x03)
                    {
                        return false;
                    }

                    src = "eth " + Convert.ToHexString(span[6..12]);
                    dst = "eth " + Convert.ToHexString(span[..6]);
                    npdu = data.AsMemory(at + 5);
                    return true;
                }

                return etherType == 0x0800 && TryIp(data, at + 2, out src, out dst, out npdu);

            case LinkRaw or LinkIpv4:
                return TryIp(data, 0, out src, out dst, out npdu);
            case LinkNull:
                return data.Length > 4 && TryIp(data, 4, out src, out dst, out npdu);
            case LinkLinuxSll:
                return data.Length > 16 && BinaryPrimitives.ReadUInt16BigEndian(span[14..]) == 0x0800 && TryIp(data, 16, out src, out dst, out npdu);
            case LinkLinuxSll2:
                return data.Length > 20 && BinaryPrimitives.ReadUInt16BigEndian(span) == 0x0800 && TryIp(data, 20, out src, out dst, out npdu);
            default:
                return false;
        }
    }

    private static bool TryIp(byte[] data, int at, out string src, out string dst, out ReadOnlyMemory<byte> npdu)
    {
        src = dst = "";
        npdu = default;
        if (data.Length < at + 28 || data[at] >> 4 != 4 || data[at + 9] != 17)
        {
            return false;
        }

        var ihl = (data[at] & 0x0F) * 4;
        var udp = at + ihl;
        if (data.Length < udp + 8)
        {
            return false;
        }

        var srcIp = new IPAddress(data.AsSpan(at + 12, 4));
        var dstIp = new IPAddress(data.AsSpan(at + 16, 4));
        var srcPort = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(udp));
        var dstPort = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(udp + 2));
        var payload = data.AsMemory(udp + 8);
        if (payload.Length < 4 || payload.Span[0] != BvlcMessage.TypeIPv4)
        {
            return false;
        }

        var bvlc = BvlcMessage.Decode(payload);
        if (!bvlc.Success || !bvlc.Value!.CarriesNpdu)
        {
            return false;
        }

        // Forwarded-NPDU carries the original sender's address.
        src = bvlc.Value.Address is { } original ? original.ToString() : $"{srcIp}:{srcPort}";
        dst = $"{dstIp}:{dstPort}";
        npdu = bvlc.Value.Npdu;
        return true;
    }
}
