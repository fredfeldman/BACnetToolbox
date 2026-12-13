using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Encoding;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Protocol.Tests;

public class ConstructedValueTests
{
    private static readonly ObjectIdentifier Dev = new(ObjectType.Device, 389001);
    private static readonly ObjectIdentifier Ai1 = new(ObjectType.AnalogInput, 1);
    private static readonly BacnetDateTime Noon = new(new BacnetDate(126, 12, 3, 4), new BacnetTime(12, 0, 0, 0));
    private static readonly BacnetBitString Flags = BacnetBitString.Parse("0000");

    private static List<BacnetValue> Values(string hex)
    {
        var r = new BacnetReader(Hex.Parse(hex));
        var list = new List<BacnetValue>();
        while (!r.EndOfData)
        {
            list.Add(r.ReadAnyValue());
        }

        return list;
    }

    [Fact]
    public void Priority_array_whole_indexed_and_size()
    {
        // Slots 1–7 null, slot 8 = 22.0, slots 9–16 null.
        var values = Values("00 00 00 00 00 00 00 44 41 B0 00 00 00 00 00 00 00 00 00 00");
        var all = PropertyDatatypes.Decode(PropertyIdentifier.PriorityArray, null, values).ValueOrThrow();
        Assert.Equal(16, all.Items.Count);
        var slots = all.Items.Cast<PriorityValue>().ToList();
        Assert.Equal(7, slots.FindIndex(s => !s.IsRelinquished));
        Assert.Equal(BacnetValue.Real(22), slots[7].Value);

        var one = PropertyDatatypes.Decode(PropertyIdentifier.PriorityArray, 8, Values("44 41 B0 00 00")).ValueOrThrow();
        Assert.Equal(BacnetValue.Real(22), Assert.IsType<PriorityValue>(Assert.Single(one.Items)).Value);

        var size = PropertyDatatypes.Decode(PropertyIdentifier.PriorityArray, 0, Values("21 10")).ValueOrThrow();
        Assert.True(size.IsArraySize);
        Assert.Equal(BacnetValue.Unsigned(16), Assert.Single(size.Items));

        Assert.Equal(Hex.Of(Hex.Parse("00 00 00 00 00 00 00 44 41 B0 00 00 00 00 00 00 00 00 00 00")), Encoded(all));
    }

    [Fact]
    public void Priority_value_date_time_choice()
    {
        var v = PropertyDatatypes.Decode(PropertyIdentifier.PriorityArray, 1, Values("1E A4 7E 0C 03 04 B4 0C 00 00 00 1F")).ValueOrThrow();
        Assert.Equal(Noon, Assert.IsType<PriorityValue>(Assert.Single(v.Items)).DateTime);
    }

    [Fact]
    public void Weekly_schedule_from_wire_bytes()
    {
        // Monday: 08:00 → active, 17:00 → inactive; the other six days empty.
        const string hex = "0E B4 08 00 00 00 91 01 B4 11 00 00 00 91 00 0F 0E 0F 0E 0F 0E 0F 0E 0F 0E 0F 0E 0F";
        var week = PropertyDatatypes.Decode(PropertyIdentifier.WeeklySchedule, null, Values(hex)).ValueOrThrow();
        Assert.Equal(7, week.Items.Count);
        var monday = Assert.IsType<DailySchedule>(week.Items[0]);
        Assert.Equal([new TimeValue(new BacnetTime(8, 0, 0, 0), BacnetValue.Enumerated(1)), new TimeValue(new BacnetTime(17, 0, 0, 0), BacnetValue.Enumerated(0))], monday.Entries);
        Assert.Equal(Hex.Of(Hex.Parse(hex)), Encoded(week));
    }

    [Fact]
    public void Log_buffer_is_typed_only_for_trend_log()
    {
        Assert.NotNull(PropertyDatatypes.Find(PropertyIdentifier.LogBuffer));
        Assert.NotNull(PropertyDatatypes.Find(PropertyIdentifier.LogBuffer, ObjectType.TrendLog));
        Assert.Null(PropertyDatatypes.Find(PropertyIdentifier.LogBuffer, ObjectType.TrendLogMultiple));
        Assert.Null(PropertyDatatypes.Find(PropertyIdentifier.PresentValue));

        var generic = PropertyDatatypes.Decode(PropertyIdentifier.PresentValue, null, [BacnetValue.Real(1)]).ValueOrThrow();
        Assert.Null(generic.Datatype);
        Assert.Equal(BacnetValue.Real(1), Assert.Single(generic.Items));
    }

    [Fact]
    public void Read_range_items_decode_as_log_records()
    {
        var record = new LogRecord(Noon, LogDatumKind.Real, BacnetValue.Real(21.5f), null, null, Flags);
        var items = PropertyDatatypes.Encode(new TypedPropertyValue(PropertyDatatypes.Find(PropertyIdentifier.LogBuffer), [record, record]));
        var ack = new ReadRangeAck(new ObjectIdentifier(ObjectType.TrendLog, 1), PropertyIdentifier.LogBuffer, null, BacnetBitString.Parse("110"), 2, items, 1);
        var back = ServiceCodec.Decode<ReadRangeAck>(ServiceCodec.Encode(ack)).ValueOrThrow();
        var typed = PropertyDatatypes.Decode(back.Property, null, back.ItemData, ObjectType.TrendLog).ValueOrThrow();
        Assert.Equal([record, record], typed.Items);
    }

    [Fact]
    public void Wrong_datatype_reports_failure_not_exception()
    {
        var r = PropertyDatatypes.Decode(PropertyIdentifier.EffectivePeriod, null, [BacnetValue.Real(1)]);
        Assert.False(r.Success);
        Assert.Contains("BACnetDateRange", r.Error!.Reason, StringComparison.Ordinal);
    }

    public static TheoryData<PropertyIdentifier, uint?, object[]> Samples => new()
    {
        { PropertyIdentifier.EventParameters, null, [new EventParameter.ChangeOfBitstring(5, BacnetBitString.Parse("0101"), [BacnetBitString.Parse("0001"), BacnetBitString.Parse("0100")])] },
        { PropertyIdentifier.EventParameters, null, [new EventParameter.ChangeOfState(0, [new BacnetValue.ContextValue(11, [3])])] },
        { PropertyIdentifier.EventParameters, null, [new EventParameter.ChangeOfValue(2, null, 0.5f)] },
        { PropertyIdentifier.EventParameters, null, [new EventParameter.ChangeOfValue(2, BacnetBitString.Parse("0110"), null)] },
        { PropertyIdentifier.EventParameters, null, [new EventParameter.FloatingLimit(10, new DeviceObjectPropertyReference(new ObjectIdentifier(ObjectType.AnalogValue, 1), PropertyIdentifier.PresentValue, null, Dev), 2, 3, 0.5f)] },
        { PropertyIdentifier.EventParameters, null, [new EventParameter.OutOfRange(0, 15, 28, 0.5f)] },
        { PropertyIdentifier.PriorityArray, null, [.. Enumerable.Repeat(new PriorityValue(BacnetValue.Null), 15), new PriorityValue(new BacnetValue.ConstructedValue(0, [BacnetValue.Real(1)]))] },
        { PropertyIdentifier.ExceptionSchedule, null,
            [
                new SpecialEvent(CalendarEntry.OfDate(new BacnetDate(126, 12, 25, 255)), null, [new TimeValue(new BacnetTime(0, 0, 0, 0), BacnetValue.Enumerated(0))], 10),
                new SpecialEvent(CalendarEntry.OfWeekNDay(255, 255, 7), null, [], 16),
                new SpecialEvent(CalendarEntry.OfRange(new DateRange(new BacnetDate(126, 12, 24, 255), new BacnetDate(127, 1, 2, 255))), null, [new TimeValue(new BacnetTime(6, 0, 0, 0), BacnetValue.Null)], 1),
                new SpecialEvent(null, new ObjectIdentifier(ObjectType.Calendar, 1), [new TimeValue(new BacnetTime(7, 30, 0, 0), BacnetValue.Real(21))], 5),
            ]
        },
        { PropertyIdentifier.EffectivePeriod, null, [new DateRange(new BacnetDate(255, 255, 255, 255), new BacnetDate(255, 255, 255, 255))] },
        { PropertyIdentifier.DateList, null, [CalendarEntry.OfDate(new BacnetDate(126, 1, 1, 255)), CalendarEntry.OfWeekNDay(12, 255, 1)] },
        { PropertyIdentifier.RecipientList, null,
            [
                new Destination(BacnetBitString.Parse("1111111"), new BacnetTime(0, 0, 0, 0), new BacnetTime(23, 59, 59, 99), BacnetRecipient.OfDevice(Dev), 1, true, BacnetBitString.Parse("111")),
                new Destination(BacnetBitString.Parse("1111100"), new BacnetTime(8, 0, 0, 0), new BacnetTime(17, 0, 0, 0), BacnetRecipient.OfAddress(0, []), 7, false, BacnetBitString.Parse("100")),
            ]
        },
        { PropertyIdentifier.ActiveCovSubscriptions, null,
            [new CovSubscription(new RecipientProcess(BacnetRecipient.OfAddress(5, [0x0A]), 17), new ObjectPropertyReference(Ai1, PropertyIdentifier.PresentValue), true, 299, 0.5f)]
        },
        { PropertyIdentifier.DeviceAddressBinding, null, [new AddressBinding(Dev, 0, [192, 168, 1, 10, 0xBA, 0xC0]), new AddressBinding(new ObjectIdentifier(ObjectType.Device, 2), 5, [0x0B])] },
        { PropertyIdentifier.LogBuffer, null,
            [
                new LogRecord(Noon, LogDatumKind.LogStatus, new BacnetValue.BitStringValue(BacnetBitString.Parse("010")), null, null, null),
                new LogRecord(Noon, LogDatumKind.Boolean, BacnetValue.Of(true), null, null, Flags),
                new LogRecord(Noon, LogDatumKind.Enumerated, BacnetValue.Enumerated(3), null, null, null),
                new LogRecord(Noon, LogDatumKind.Unsigned, BacnetValue.Unsigned(70000), null, null, null),
                new LogRecord(Noon, LogDatumKind.Signed, BacnetValue.Signed(-5), null, null, null),
                new LogRecord(Noon, LogDatumKind.BitString, new BacnetValue.BitStringValue(BacnetBitString.Parse("1")), null, null, null),
                new LogRecord(Noon, LogDatumKind.Null, BacnetValue.Null, null, null, null),
                new LogRecord(Noon, LogDatumKind.Failure, null, new BacnetError(ErrorClass.Object, ErrorCode.UnknownObject), null, Flags),
                new LogRecord(Noon, LogDatumKind.TimeChange, BacnetValue.Real(-3.5f), null, null, null),
                new LogRecord(Noon, LogDatumKind.AnyValue, null, null, [BacnetValue.String("x"), BacnetValue.Double(2)], null),
            ]
        },
        { PropertyIdentifier.LightingCommand, null, [new LightingCommand(LightingOperation.FadeTo, 75, null, null, 2000, 8)] },
        { PropertyIdentifier.ObjectPropertyReference, null, [new DeviceObjectPropertyReference(Ai1, PropertyIdentifier.PresentValue, null, Dev)] },
        { PropertyIdentifier.ListOfObjectPropertyReferences, null, [new DeviceObjectPropertyReference(Ai1, PropertyIdentifier.PresentValue), new DeviceObjectPropertyReference(Ai1, PropertyIdentifier.PriorityArray, 8)] },
        { PropertyIdentifier.ManipulatedVariableReference, null, [new ObjectPropertyReference(Ai1, PropertyIdentifier.PresentValue)] },
        { PropertyIdentifier.EventTimeStamps, null, [BacnetTimeStamp.OfDateTime(Noon), BacnetTimeStamp.OfSequence(3), BacnetTimeStamp.OfTime(new BacnetTime(1, 2, 3, 4))] },
        { PropertyIdentifier.EventTimeStamps, 2, [BacnetTimeStamp.OfSequence(3)] },
        { PropertyIdentifier.TimeOfDeviceRestart, null, [BacnetTimeStamp.OfDateTime(Noon)] },
        { PropertyIdentifier.StartTime, null, [Noon] },
    };

    [Theory]
    [MemberData(nameof(Samples))]
    public void Typed_values_round_trip(PropertyIdentifier property, uint? index, object[] items)
    {
        var type = PropertyDatatypes.Find(property);
        Assert.NotNull(type);
        var original = new TypedPropertyValue(type, items);
        var generic = PropertyDatatypes.Encode(original);

        // Through a real ReadProperty-ACK on the wire and back.
        var ack = new ReadPropertyAck(Ai1, property, index, generic);
        var wire = ServiceCodec.Decode<ReadPropertyAck>(ServiceCodec.Encode(ack)).ValueOrThrow();
        var back = PropertyDatatypes.Decode(property, index, wire.Value).ValueOrThrow();
        Assert.Equal(original, back);
    }

    public static TheoryData<NotificationParameters> NotificationSamples => new()
    {
        new NotificationParameters.ChangeOfBitstring(BacnetBitString.Parse("101"), Flags),
        new NotificationParameters.ChangeOfState(new BacnetValue.ContextValue(2, [1]), Flags),
        new NotificationParameters.ChangeOfValue(null, 1.5f, Flags),
        new NotificationParameters.ChangeOfValue(BacnetBitString.Parse("01"), null, Flags),
        new NotificationParameters.CommandFailure([BacnetValue.Enumerated(1)], Flags, [BacnetValue.Enumerated(0)]),
        new NotificationParameters.FloatingLimit(25, Flags, 21, 2),
        new NotificationParameters.OutOfRange(90, BacnetBitString.Parse("1000"), 1, 85),
        new NotificationParameters.ChangeOfLifeSafety(2, 1, Flags, LifeSafetyOperation.Silence),
        new NotificationParameters.UnsignedRange(1000, Flags, 900),
        new NotificationParameters.ChangeOfStatusFlags([BacnetValue.Real(3)], Flags),
        new NotificationParameters.ChangeOfStatusFlags(null, Flags),
        new NotificationParameters.ChangeOfReliability(7, Flags, [new PropertyValue(PropertyIdentifier.PresentValue, null, [BacnetValue.Real(0)])]),
        new NotificationParameters.Other(9, [new BacnetValue.ContextValue(0, [1, 4]), new BacnetValue.ContextValue(1, [2])]),
    };

    [Theory]
    [MemberData(nameof(NotificationSamples))]
    public void Notification_parameters_round_trip_through_event_notification(NotificationParameters p)
    {
        var n = new EventNotification(1, Dev, Ai1, BacnetTimeStamp.OfSequence(1), 5, 100, p.EventType, null, NotifyType.Alarm, true, EventState.Normal, EventState.HighLimit, p.ToEventValues());
        var back = ServiceCodec.Decode<EventNotification>(ServiceCodec.Encode(n)).ValueOrThrow();
        Assert.Equal(p, NotificationParameters.Decode(back.EventValues!).ValueOrThrow());
    }

    [Fact]
    public void Out_of_range_parameters_from_wire_bytes()
    {
        // [5]{ [0] 90.0, [1] status flags in-alarm, [2] deadband 1.0, [3] limit 85.0 }
        var values = Values("5E 0C 42 B4 00 00 1A 04 80 2C 3F 80 00 00 3C 42 AA 00 00 5F");
        var p = Assert.IsType<NotificationParameters.OutOfRange>(NotificationParameters.Decode(values).ValueOrThrow());
        Assert.Equal(90f, p.ExceedingValue);
        Assert.Equal(85f, p.ExceededLimit);
        Assert.True(p.StatusFlags[0]);
        Assert.Equal(EventType.OutOfRange, p.EventType);
    }

    /// <summary>Mutated encodings must never throw from the typed decoders.</summary>
    [Fact]
    public void Typed_decoders_never_throw_on_garbage()
    {
        var rng = new Random(20261204);
        var seeds = new List<(PropertyIdentifier Property, uint? Index, byte[] Bytes)>();
        foreach (object[] row in Samples)
        {
            seeds.Add(((PropertyIdentifier)row[0], (uint?)row[1], EncodedBytes((PropertyIdentifier)row[0], (object[])row[2])));
        }

        foreach (NotificationParameters p in NotificationSamples)
        {
            seeds.Add((PropertyIdentifier.PriorityArray, null, Encode(p.ToEventValues())));
        }

        for (var i = 0; i < 20_000; i++)
        {
            var seed = seeds[rng.Next(seeds.Count)];
            var input = (byte[])seed.Bytes.Clone();
            for (var m = rng.Next(1, 4); m > 0 && input.Length > 0; m--)
            {
                input[rng.Next(input.Length)] = (byte)rng.Next(256);
            }

            List<BacnetValue> values;
            try
            {
                values = Values(Hex.Of(input));
            }
            catch (BacnetDecodeException)
            {
                continue;
            }

            _ = PropertyDatatypes.Decode(seed.Property, seed.Index, values);
            _ = PropertyDatatypes.Decode(PropertyIdentifier.LogBuffer, null, values);
            _ = PropertyDatatypes.Decode(PropertyIdentifier.ExceptionSchedule, null, values);
            _ = NotificationParameters.Decode(values);
        }
    }

    private static byte[] EncodedBytes(PropertyIdentifier property, object[] items) =>
        Encode(PropertyDatatypes.Encode(new TypedPropertyValue(PropertyDatatypes.Find(property), items)));

    private static byte[] Encode(IEnumerable<BacnetValue> values)
    {
        var w = new BacnetWriter();
        foreach (var v in values)
        {
            w.WriteValue(v);
        }

        return w.ToArray();
    }

    private static string Encoded(TypedPropertyValue v) => Hex.Of(Encode(PropertyDatatypes.Encode(v)));
}
