using BACnetToolbox.Protocol.Encoding;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Protocol.Constructed;

/// <summary>
/// BACnetEventParameter [135 §21]: an Event Enrollment's algorithm and its settings (Event_Parameters). The choice tag
/// equals the <see cref="EventType"/> number. CHANGE_OF_BITSTRING, CHANGE_OF_STATE, CHANGE_OF_VALUE, FLOATING_LIMIT and
/// OUT_OF_RANGE are typed; every other choice is kept as <see cref="Other"/> with its decoded tags.
/// </summary>
public abstract record EventParameter : IBacnetCodec<EventParameter>
{
    public abstract byte Tag { get; }

    public EventType EventType => (EventType)Tag;

    /// <summary>Seconds the condition must hold before the transition (null when the choice is not typed).</summary>
    public abstract uint? Delay { get; }

    protected abstract void WriteBody(BacnetWriter w);

    /// <summary>[0] time-delay, [1] list-of-values: the BACnetPropertyStates that count as offnormal (context values).</summary>
    public sealed record ChangeOfState(uint TimeDelay, IReadOnlyList<BacnetValue> AlarmValues) : EventParameter
    {
        public override byte Tag => 1;

        public override uint? Delay => TimeDelay;

        protected override void WriteBody(BacnetWriter w)
        {
            w.WriteContextUnsigned(0, TimeDelay);
            w.WriteOpeningTag(1);
            foreach (var v in AlarmValues)
            {
                w.WriteValue(v);
            }

            w.WriteClosingTag(1);
        }

        public bool Equals(ChangeOfState? other) => other is not null && TimeDelay == other.TimeDelay && AlarmValues.SequenceEqual(other.AlarmValues);

        public override int GetHashCode() => HashCode.Combine(TimeDelay, AlarmValues.Count);

        public override string ToString() => $"change-of-state: alarm values {string.Join(", ", AlarmValues.Select(DescribeState))}, time delay {TimeDelay} s";
    }

    /// <summary>[0] time-delay, [1] low-limit, [2] high-limit, [3] deadband.</summary>
    public sealed record OutOfRange(uint TimeDelay, float LowLimit, float HighLimit, float Deadband) : EventParameter
    {
        public override byte Tag => 5;

        public override uint? Delay => TimeDelay;

        protected override void WriteBody(BacnetWriter w)
        {
            w.WriteContextUnsigned(0, TimeDelay);
            w.WriteContextReal(1, LowLimit);
            w.WriteContextReal(2, HighLimit);
            w.WriteContextReal(3, Deadband);
        }

        public override string ToString() =>
            string.Create(System.Globalization.CultureInfo.InvariantCulture, $"out-of-range: low {LowLimit}, high {HighLimit}, deadband {Deadband}, time delay {TimeDelay} s");
    }

    /// <summary>[0] time-delay, [1] bitmask, [2] list-of-bitstring-values: offnormal while the value AND the bitmask equals one of them.</summary>
    public sealed record ChangeOfBitstring(uint TimeDelay, BacnetBitString Bitmask, IReadOnlyList<BacnetBitString> AlarmValues) : EventParameter
    {
        public override byte Tag => 0;

        public override uint? Delay => TimeDelay;

        protected override void WriteBody(BacnetWriter w)
        {
            w.WriteContextUnsigned(0, TimeDelay);
            w.WriteContextBitString(1, Bitmask);
            w.WriteOpeningTag(2);
            foreach (var v in AlarmValues)
            {
                w.WriteBitString(v);
            }

            w.WriteClosingTag(2);
        }

        public bool Equals(ChangeOfBitstring? other) =>
            other is not null && TimeDelay == other.TimeDelay && Bitmask.Equals(other.Bitmask) && AlarmValues.SequenceEqual(other.AlarmValues);

        public override int GetHashCode() => HashCode.Combine(TimeDelay, Bitmask, AlarmValues.Count);

        public override string ToString() => $"change-of-bitstring: mask {Bitmask}, alarm values {string.Join(", ", AlarmValues)}, time delay {TimeDelay} s";
    }

    /// <summary>
    /// [0] time-delay, [1] cov-criteria: [0] bitmask or [1] referenced-property-increment. A NORMAL to NORMAL transition
    /// each time the value moves by the increment, or a masked bit changes.
    /// </summary>
    public sealed record ChangeOfValue(uint TimeDelay, BacnetBitString? Bitmask, float? Increment) : EventParameter
    {
        public override byte Tag => 2;

        public override uint? Delay => TimeDelay;

        protected override void WriteBody(BacnetWriter w)
        {
            w.WriteContextUnsigned(0, TimeDelay);
            w.WriteOpeningTag(1);
            if (Bitmask is { } b)
            {
                w.WriteContextBitString(0, b);
            }
            else
            {
                w.WriteContextReal(1, Increment ?? 0);
            }

            w.WriteClosingTag(1);
        }

        public override string ToString() => Bitmask is { } b
            ? $"change-of-value: bitmask {b}, time delay {TimeDelay} s"
            : string.Create(System.Globalization.CultureInfo.InvariantCulture, $"change-of-value: increment {Increment}, time delay {TimeDelay} s");
    }

    /// <summary>
    /// [0] time-delay, [1] setpoint-reference, [2] low-diff-limit, [3] high-diff-limit, [4] deadband: OUT_OF_RANGE around
    /// a moving setpoint.
    /// </summary>
    public sealed record FloatingLimit(uint TimeDelay, DeviceObjectPropertyReference Setpoint, float LowDiffLimit, float HighDiffLimit, float Deadband) : EventParameter
    {
        public override byte Tag => 4;

        public override uint? Delay => TimeDelay;

        protected override void WriteBody(BacnetWriter w)
        {
            w.WriteContextUnsigned(0, TimeDelay);
            w.WriteOpeningTag(1);
            Setpoint.Encode(w);
            w.WriteClosingTag(1);
            w.WriteContextReal(2, LowDiffLimit);
            w.WriteContextReal(3, HighDiffLimit);
            w.WriteContextReal(4, Deadband);
        }

        public override string ToString() => string.Create(System.Globalization.CultureInfo.InvariantCulture,
            $"floating-limit: setpoint {Setpoint}, low diff {LowDiffLimit}, high diff {HighDiffLimit}, deadband {Deadband}, time delay {TimeDelay} s");
    }

    /// <summary>Any other algorithm, kept as its decoded values.</summary>
    public sealed record Other(byte ChoiceTag, IReadOnlyList<BacnetValue> Values) : EventParameter
    {
        public override byte Tag => ChoiceTag;

        public override uint? Delay => null;

        protected override void WriteBody(BacnetWriter w)
        {
            foreach (var v in Values)
            {
                w.WriteValue(v);
            }
        }

        public bool Equals(Other? other) => other is not null && ChoiceTag == other.ChoiceTag && Values.SequenceEqual(other.Values);

        public override int GetHashCode() => ChoiceTag;

        public override string ToString() => $"{EventType}: {string.Join(" ", Values)}";
    }

    public void Encode(BacnetWriter w)
    {
        w.WriteOpeningTag(Tag);
        WriteBody(w);
        w.WriteClosingTag(Tag);
    }

    public static EventParameter Decode(BacnetReader r)
    {
        var at = r.AbsolutePosition;
        var t = r.ReadTag();
        if (t.Kind != TagKind.Opening)
        {
            throw new BacnetDecodeException(at, $"expected an event-parameter choice, found {t}");
        }

        EventParameter result;
        switch (t.Number)
        {
            case 0:
            {
                at = r.AbsolutePosition;
                var delay0 = ServiceCodec.ToUInt32(r.ReadContextUnsigned(0), at, "time delay");
                var mask = r.ReadContextBitString(1);
                r.ReadOpeningTag(2);
                var bits = new List<BacnetBitString>();
                while (!r.NextIsClosing(2))
                {
                    bits.Add(r.ReadBitString());
                }

                r.ReadClosingTag(2);
                result = new ChangeOfBitstring(delay0, mask, bits);
                break;
            }

            case 2:
            {
                at = r.AbsolutePosition;
                var delay2 = ServiceCodec.ToUInt32(r.ReadContextUnsigned(0), at, "time delay");
                r.ReadOpeningTag(1);
                result = r.NextIsContext(0) ? new ChangeOfValue(delay2, r.ReadContextBitString(0), null) : new ChangeOfValue(delay2, null, r.ReadContextReal(1));
                r.ReadClosingTag(1);
                break;
            }

            case 4:
            {
                at = r.AbsolutePosition;
                var delay4 = ServiceCodec.ToUInt32(r.ReadContextUnsigned(0), at, "time delay");
                r.ReadOpeningTag(1);
                var setpoint = DeviceObjectPropertyReference.Decode(r);
                r.ReadClosingTag(1);
                result = new FloatingLimit(delay4, setpoint, r.ReadContextReal(2), r.ReadContextReal(3), r.ReadContextReal(4));
                break;
            }

            case 1:
                at = r.AbsolutePosition;
                var delay = ServiceCodec.ToUInt32(r.ReadContextUnsigned(0), at, "time delay");
                r.ReadOpeningTag(1);
                var values = new List<BacnetValue>();
                while (!r.NextIsClosing(1))
                {
                    at = r.AbsolutePosition;
                    var v = r.ReadAnyValue();
                    values.Add(v is BacnetValue.ContextValue ? v : throw new BacnetDecodeException(at, "list-of-values must hold context-tagged BACnetPropertyStates"));
                }

                r.ReadClosingTag(1);
                result = new ChangeOfState(delay, values);
                break;

            case 5:
                at = r.AbsolutePosition;
                result = new OutOfRange(ServiceCodec.ToUInt32(r.ReadContextUnsigned(0), at, "time delay"), r.ReadContextReal(1), r.ReadContextReal(2), r.ReadContextReal(3));
                break;

            default:
                return new Other(t.Number, r.ReadValuesUntilClosing(t.Number));
        }

        r.ReadClosingTag(t.Number);
        return result;
    }

    /// <summary>
    /// The BACnetPropertyStates choice for a Present_Value: boolean-value [0], binary-value [1] (enumerated) or
    /// unsigned-value [11] (multi-state).
    /// </summary>
    public static BacnetValue.ContextValue StateOf(BacnetValue value) => value switch
    {
        BacnetValue.BooleanValue b => new(0, [b.Value ? (byte)1 : (byte)0]),
        BacnetValue.EnumeratedValue e => new(1, Minimal(e.Value)),
        BacnetValue.UnsignedValue u => new(11, Minimal(u.Value)),
        _ => throw new ArgumentException($"{value} has no BACnetPropertyStates choice here.", nameof(value)),
    };

    /// <summary>"binary-value 1", "unsigned-value 3", or the raw choice.</summary>
    public static string DescribeState(BacnetValue state) => state is BacnetValue.ContextValue c
        ? (c.TagNumber switch { 0 => "boolean-value ", 1 => "binary-value ", 11 => "unsigned-value ", _ => $"[{c.TagNumber}] " }) + Number(c.Content).ToString(System.Globalization.CultureInfo.InvariantCulture)
        : state.ToString();

    private static ulong Number(byte[] content) => content.Aggregate(0UL, (n, b) => (n << 8) | b);

    private static byte[] Minimal(ulong value)
    {
        var bytes = new List<byte>();
        do
        {
            bytes.Insert(0, (byte)value);
            value >>= 8;
        }
        while (value != 0);
        return [.. bytes];
    }
}
