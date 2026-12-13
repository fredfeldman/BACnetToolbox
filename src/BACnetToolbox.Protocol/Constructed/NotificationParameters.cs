using BACnetToolbox.Protocol.Encoding;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Protocol.Constructed;

/// <summary>
/// BACnetNotificationParameters [135 §21]: the event values [12] of an event notification. The choice
/// tag equals the <see cref="EventType"/> number. The common algorithms are typed; every other choice
/// is kept as <see cref="Other"/> with its decoded tags.
/// </summary>
public abstract record NotificationParameters
{
    public abstract byte Tag { get; }

    public EventType EventType => (EventType)Tag;

    protected abstract void WriteBody(BacnetWriter w);

    /// <summary>[0] referenced-bitstring, [1] status-flags.</summary>
    public sealed record ChangeOfBitstring(BacnetBitString ReferencedBitstring, BacnetBitString StatusFlags) : NotificationParameters
    {
        public override byte Tag => 0;

        protected override void WriteBody(BacnetWriter w)
        {
            w.WriteContextBitString(0, ReferencedBitstring);
            w.WriteContextBitString(1, StatusFlags);
        }
    }

    /// <summary>[0] new-state (a BACnetPropertyStates choice, kept as its context value), [1] status-flags.</summary>
    public sealed record ChangeOfState(BacnetValue NewState, BacnetBitString StatusFlags) : NotificationParameters
    {
        public override byte Tag => 1;

        protected override void WriteBody(BacnetWriter w)
        {
            w.WriteOpeningTag(0);
            w.WriteValue(NewState);
            w.WriteClosingTag(0);
            w.WriteContextBitString(1, StatusFlags);
        }
    }

    /// <summary>[0] new-value: changed-bits [0] or changed-value [1]; [1] status-flags.</summary>
    public sealed record ChangeOfValue(BacnetBitString? ChangedBits, float? ChangedValue, BacnetBitString StatusFlags) : NotificationParameters
    {
        public override byte Tag => 2;

        protected override void WriteBody(BacnetWriter w)
        {
            w.WriteOpeningTag(0);
            if (ChangedBits is { } bits)
            {
                w.WriteContextBitString(0, bits);
            }
            else
            {
                w.WriteContextReal(1, ChangedValue ?? throw new InvalidOperationException("Change-of-value needs changed bits or a changed value."));
            }

            w.WriteClosingTag(0);
            w.WriteContextBitString(1, StatusFlags);
        }
    }

    /// <summary>[0] command-value, [1] status-flags, [2] feedback-value.</summary>
    public sealed record CommandFailure(IReadOnlyList<BacnetValue> CommandValue, BacnetBitString StatusFlags, IReadOnlyList<BacnetValue> FeedbackValue) : NotificationParameters
    {
        public override byte Tag => 3;

        protected override void WriteBody(BacnetWriter w)
        {
            ServiceHelpers.WriteAbstract(w, 0, CommandValue);
            w.WriteContextBitString(1, StatusFlags);
            ServiceHelpers.WriteAbstract(w, 2, FeedbackValue);
        }

        public bool Equals(CommandFailure? other) =>
            other is not null && StatusFlags.Equals(other.StatusFlags) && CommandValue.SequenceEqual(other.CommandValue) && FeedbackValue.SequenceEqual(other.FeedbackValue);

        public override int GetHashCode() => StatusFlags.GetHashCode();
    }

    /// <summary>[0] reference-value, [1] status-flags, [2] setpoint-value, [3] error-limit.</summary>
    public sealed record FloatingLimit(float ReferenceValue, BacnetBitString StatusFlags, float SetpointValue, float ErrorLimit) : NotificationParameters
    {
        public override byte Tag => 4;

        protected override void WriteBody(BacnetWriter w)
        {
            w.WriteContextReal(0, ReferenceValue);
            w.WriteContextBitString(1, StatusFlags);
            w.WriteContextReal(2, SetpointValue);
            w.WriteContextReal(3, ErrorLimit);
        }
    }

    /// <summary>[0] exceeding-value, [1] status-flags, [2] deadband, [3] exceeded-limit.</summary>
    public sealed record OutOfRange(float ExceedingValue, BacnetBitString StatusFlags, float Deadband, float ExceededLimit) : NotificationParameters
    {
        public override byte Tag => 5;

        protected override void WriteBody(BacnetWriter w)
        {
            w.WriteContextReal(0, ExceedingValue);
            w.WriteContextBitString(1, StatusFlags);
            w.WriteContextReal(2, Deadband);
            w.WriteContextReal(3, ExceededLimit);
        }
    }

    /// <summary>[0] new-state, [1] new-mode, [2] status-flags, [3] operation-expected.</summary>
    public sealed record ChangeOfLifeSafety(uint NewState, uint NewMode, BacnetBitString StatusFlags, LifeSafetyOperation OperationExpected) : NotificationParameters
    {
        public override byte Tag => 8;

        protected override void WriteBody(BacnetWriter w)
        {
            w.WriteContextEnumerated(0, NewState);
            w.WriteContextEnumerated(1, NewMode);
            w.WriteContextBitString(2, StatusFlags);
            w.WriteContextEnumerated(3, (uint)OperationExpected);
        }
    }

    /// <summary>[0] exceeding-value, [1] status-flags, [2] exceeded-limit.</summary>
    public sealed record UnsignedRange(uint ExceedingValue, BacnetBitString StatusFlags, uint ExceededLimit) : NotificationParameters
    {
        public override byte Tag => 11;

        protected override void WriteBody(BacnetWriter w)
        {
            w.WriteContextUnsigned(0, ExceedingValue);
            w.WriteContextBitString(1, StatusFlags);
            w.WriteContextUnsigned(2, ExceededLimit);
        }
    }

    /// <summary>[0] present-value (optional), [1] referenced-flags.</summary>
    public sealed record ChangeOfStatusFlags(IReadOnlyList<BacnetValue>? PresentValue, BacnetBitString ReferencedFlags) : NotificationParameters
    {
        public override byte Tag => 18;

        protected override void WriteBody(BacnetWriter w)
        {
            if (PresentValue is { } pv)
            {
                ServiceHelpers.WriteAbstract(w, 0, pv);
            }

            w.WriteContextBitString(1, ReferencedFlags);
        }

        public bool Equals(ChangeOfStatusFlags? other) =>
            other is not null && ReferencedFlags.Equals(other.ReferencedFlags) && ServiceHelpers.SameValues(PresentValue, other.PresentValue);

        public override int GetHashCode() => ReferencedFlags.GetHashCode();
    }

    /// <summary>[0] reliability, [1] status-flags, [2] property-values.</summary>
    public sealed record ChangeOfReliability(uint Reliability, BacnetBitString StatusFlags, IReadOnlyList<PropertyValue> PropertyValues) : NotificationParameters
    {
        public override byte Tag => 19;

        protected override void WriteBody(BacnetWriter w)
        {
            w.WriteContextEnumerated(0, Reliability);
            w.WriteContextBitString(1, StatusFlags);
            w.WriteOpeningTag(2);
            foreach (var pv in PropertyValues)
            {
                pv.Encode(w);
            }

            w.WriteClosingTag(2);
        }

        public bool Equals(ChangeOfReliability? other) =>
            other is not null && Reliability == other.Reliability && StatusFlags.Equals(other.StatusFlags) && PropertyValues.SequenceEqual(other.PropertyValues);

        public override int GetHashCode() => HashCode.Combine(Reliability, StatusFlags);
    }

    /// <summary>Any other choice, kept as its decoded tags.</summary>
    public sealed record Other(byte ChoiceTag, IReadOnlyList<BacnetValue> Values) : NotificationParameters
    {
        public override byte Tag => ChoiceTag;

        protected override void WriteBody(BacnetWriter w)
        {
            foreach (var v in Values)
            {
                w.WriteValue(v);
            }
        }

        public bool Equals(Other? other) => other is not null && ChoiceTag == other.ChoiceTag && Values.SequenceEqual(other.Values);

        public override int GetHashCode() => ChoiceTag;
    }

    /// <summary>The generic event values, as <see cref="EventNotification.EventValues"/> carries them.</summary>
    public List<BacnetValue> ToEventValues()
    {
        var w = new BacnetWriter();
        w.WriteOpeningTag(Tag);
        WriteBody(w);
        w.WriteClosingTag(Tag);
        return [new BacnetReader(w.ToArray()).ReadAnyValue()];
    }

    /// <summary>Decode <see cref="EventNotification.EventValues"/> into typed parameters.</summary>
    public static DecodeResult<NotificationParameters> Decode(IReadOnlyList<BacnetValue> eventValues)
    {
        var w = new BacnetWriter();
        foreach (var v in eventValues)
        {
            w.WriteValue(v);
        }

        var r = new BacnetReader(w.ToArray());
        try
        {
            var value = Read(r);
            return r.EndOfData
                ? DecodeResult<NotificationParameters>.Ok(value)
                : DecodeResult<NotificationParameters>.Fail(r.AbsolutePosition, $"{r.Remaining} unexpected octets after notification parameters");
        }
        catch (BacnetDecodeException ex)
        {
            return DecodeResult<NotificationParameters>.Fail(ex.Offset, ex.Reason);
        }
    }

    private static NotificationParameters Read(BacnetReader r)
    {
        var at = r.AbsolutePosition;
        var t = r.ReadTag();
        if (t.Kind != TagKind.Opening)
        {
            throw new BacnetDecodeException(at, $"expected a notification-parameters choice, found {t}");
        }

        var tag = t.Number;
        NotificationParameters result = tag switch
        {
            0 => new ChangeOfBitstring(r.ReadContextBitString(0), r.ReadContextBitString(1)),
            1 => ReadChangeOfState(r),
            2 => ReadChangeOfValue(r),
            3 => new CommandFailure(ServiceHelpers.ReadAbstract(r, 0), r.ReadContextBitString(1), ServiceHelpers.ReadAbstract(r, 2)),
            4 => new FloatingLimit(r.ReadContextReal(0), r.ReadContextBitString(1), r.ReadContextReal(2), r.ReadContextReal(3)),
            5 => new OutOfRange(r.ReadContextReal(0), r.ReadContextBitString(1), r.ReadContextReal(2), r.ReadContextReal(3)),
            8 => new ChangeOfLifeSafety(r.ReadContextEnumerated(0), r.ReadContextEnumerated(1), r.ReadContextBitString(2), (LifeSafetyOperation)r.ReadContextEnumerated(3)),
            11 => ReadUnsignedRange(r),
            18 => new ChangeOfStatusFlags(r.NextIsOpening(0) ? ServiceHelpers.ReadAbstract(r, 0) : null, r.ReadContextBitString(1)),
            19 => ReadChangeOfReliability(r),
            _ => new Other(tag, r.ReadValuesUntilClosing(tag)),
        };

        if (result is not Other)
        {
            r.ReadClosingTag(tag);
        }

        return result;
    }

    private static ChangeOfState ReadChangeOfState(BacnetReader r)
    {
        r.ReadOpeningTag(0);
        var at = r.AbsolutePosition;
        var state = r.ReadAnyValue();
        if (state is not BacnetValue.ContextValue)
        {
            throw new BacnetDecodeException(at, "new-state must be a context-tagged BACnetPropertyStates choice");
        }

        r.ReadClosingTag(0);
        return new ChangeOfState(state, r.ReadContextBitString(1));
    }

    private static ChangeOfValue ReadChangeOfValue(BacnetReader r)
    {
        r.ReadOpeningTag(0);
        BacnetBitString? bits = null;
        float? value = null;
        if (r.NextIsContext(0))
        {
            bits = r.ReadContextBitString(0);
        }
        else
        {
            value = r.ReadContextReal(1);
        }

        r.ReadClosingTag(0);
        return new ChangeOfValue(bits, value, r.ReadContextBitString(1));
    }

    private static UnsignedRange ReadUnsignedRange(BacnetReader r)
    {
        var at = r.AbsolutePosition;
        var exceeding = ServiceCodec.ToUInt32(r.ReadContextUnsigned(0), at, "exceeding value");
        var flags = r.ReadContextBitString(1);
        at = r.AbsolutePosition;
        return new UnsignedRange(exceeding, flags, ServiceCodec.ToUInt32(r.ReadContextUnsigned(2), at, "exceeded limit"));
    }

    private static ChangeOfReliability ReadChangeOfReliability(BacnetReader r)
    {
        var reliability = r.ReadContextEnumerated(0);
        var flags = r.ReadContextBitString(1);
        r.ReadOpeningTag(2);
        var values = new List<PropertyValue>();
        while (!r.NextIsClosing(2))
        {
            values.Add(PropertyValue.Decode(r));
        }

        r.ReadClosingTag(2);
        return new ChangeOfReliability(reliability, flags, values);
    }
}
