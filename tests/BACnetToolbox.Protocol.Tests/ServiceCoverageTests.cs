using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Encoding;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Protocol.Tests;

/// <summary>Round trips and hand-encoded vectors for the services added after the first M1 slice.</summary>
public class ServiceCoverageTests
{
    private static readonly ObjectIdentifier Dev = new(ObjectType.Device, 389001);
    private static readonly ObjectIdentifier Ai1 = new(ObjectType.AnalogInput, 1);
    private static readonly ObjectIdentifier File1 = new(ObjectType.File, 1);
    private static readonly ObjectIdentifier Trend1 = new(ObjectType.TrendLog, 1);
    private static readonly BacnetDateTime Noon = new(new BacnetDate(126, 12, 2, 3), new BacnetTime(12, 0, 0, 0));
    private static readonly BacnetError ValueOutOfRange = new(ErrorClass.Property, ErrorCode.ValueOutOfRange);

    /// <summary>One sample of every new service body, used by the round-trip and fuzz tests.</summary>
    public static IEnumerable<object> Samples()
    {
        yield return new ListElementRequest(Ai1, PropertyIdentifier.RecipientList, null, [BacnetValue.Unsigned(1), new BacnetValue.ConstructedValue(0, [BacnetValue.Null])]);
        yield return new CreateObjectRequest(ObjectType.AnalogValue, null, null);
        yield return new CreateObjectRequest(null, new ObjectIdentifier(ObjectType.AnalogValue, 7), [new PropertyValue(PropertyIdentifier.PresentValue, null, [BacnetValue.Real(3)])]);
        yield return new ObjectIdentifierBody(Ai1);
        yield return new ReadRangeRequest(Trend1, PropertyIdentifier.LogBuffer, null, null);
        yield return new ReadRangeRequest(Trend1, PropertyIdentifier.LogBuffer, null, new(ReadRangeRequest.RangeKind.ByPosition, 1, null, 10));
        yield return new ReadRangeRequest(Trend1, PropertyIdentifier.LogBuffer, 2, new(ReadRangeRequest.RangeKind.BySequenceNumber, 5000, null, -25));
        yield return new ReadRangeRequest(Trend1, PropertyIdentifier.LogBuffer, null, new(ReadRangeRequest.RangeKind.ByTime, 0, Noon, 100));
        yield return new ReadRangeAck(Trend1, PropertyIdentifier.LogBuffer, null, BacnetBitString.Parse("110"), 2, [BacnetValue.Real(1), BacnetValue.Real(2)], 41);
        yield return new AtomicReadFileRequest(File1, false, 0, 480);
        yield return new AtomicReadFileRequest(File1, true, -1, 3);
        yield return new AtomicReadFileAck(true, false, 0, [[1, 2, 3]]);
        yield return new AtomicReadFileAck(false, true, 4, [[1], [], [2, 3]]);
        yield return new AtomicWriteFileRequest(File1, false, -1, [[0xAA]]);
        yield return new AtomicWriteFileRequest(File1, true, 0, [[0x41, 0x42], [0x43]]);
        yield return new AtomicWriteFileAck(false, 1024);
        yield return new AtomicWriteFileAck(true, 7);
        yield return new AcknowledgeAlarmRequest(1, Ai1, EventState.HighLimit, BacnetTimeStamp.OfDateTime(Noon), BacnetCharacterString.Utf8("operator"), BacnetTimeStamp.OfTime(new BacnetTime(12, 1, 0, 0)));
        yield return new EventNotification(1, Dev, Ai1, BacnetTimeStamp.OfSequence(42), 5, 100, EventType.OutOfRange, BacnetCharacterString.Utf8("High temp"),
            NotifyType.Alarm, true, EventState.Normal, EventState.HighLimit,
            [new BacnetValue.ConstructedValue(5, [new BacnetValue.ContextValue(0, [0x42, 0x90, 0, 0])])]);
        yield return new EventNotification(1, Dev, Ai1, BacnetTimeStamp.OfTime(new BacnetTime(1, 2, 3, 4)), 5, 100, EventType.ChangeOfState, null, NotifyType.AckNotification, null, null, EventState.Normal, null);
        yield return new EmptyBody();
        yield return new GetAlarmSummaryAck([new AlarmSummary(Ai1, EventState.HighLimit, BacnetBitString.Parse("011"))]);
        yield return new GetEnrollmentSummaryRequest(AcknowledgmentFilter.All);
        yield return new GetEnrollmentSummaryRequest(AcknowledgmentFilter.NotAcked, new RecipientProcess(BacnetRecipient.OfAddress(5, [10]), 99), EventStateFilter.Active, EventType.OutOfRange, (1, 200), 3);
        yield return new GetEnrollmentSummaryRequest(AcknowledgmentFilter.Acked, new RecipientProcess(BacnetRecipient.OfDevice(Dev), 1));
        yield return new GetEnrollmentSummaryAck([new EnrollmentSummary(Ai1, EventType.OutOfRange, EventState.Normal, 100, 5), new EnrollmentSummary(Dev, EventType.ChangeOfState, EventState.Fault, 3, null)]);
        yield return new GetEventInformationRequest();
        yield return new GetEventInformationRequest(Ai1);
        yield return new GetEventInformationAck(
        [
            new EventSummary(Ai1, EventState.HighLimit, BacnetBitString.Parse("011"),
                [BacnetTimeStamp.OfDateTime(Noon), BacnetTimeStamp.OfSequence(0), BacnetTimeStamp.OfTime(new BacnetTime(255, 255, 255, 255))],
                NotifyType.Alarm, BacnetBitString.Parse("111"), [100, 100, 200]),
        ], true);
        yield return new LifeSafetyOperationRequest(9, BacnetCharacterString.Utf8("panel"), LifeSafetyOperation.Silence, null);
        yield return new LifeSafetyOperationRequest(9, BacnetCharacterString.Utf8("panel"), LifeSafetyOperation.Reset, new ObjectIdentifier(ObjectType.LifeSafetyPoint, 3));
        yield return new SubscribeCovPropertyRequest(3, Ai1, false, 600, new PropertyReference(PropertyIdentifier.PresentValue), 0.5f);
        yield return new SubscribeCovPropertyRequest(3, Ai1, null, null, new PropertyReference(PropertyIdentifier.PresentValue, 1), null);
        yield return new SubscribeCovPropertyMultipleRequest(4, true, 300, 5,
        [
            new CovSubscriptionSpecification(Ai1, [new CovReference(new PropertyReference(PropertyIdentifier.PresentValue), 0.1f, true), new CovReference(new PropertyReference(PropertyIdentifier.StatusFlags), null, false)]),
        ]);
        yield return new CovNotificationMultiple(4, Dev, 299, Noon,
        [
            new CovMultipleObject(Ai1, [new CovMultipleValue(PropertyIdentifier.PresentValue, null, [BacnetValue.Real(21)], new BacnetTime(12, 0, 0, 50))]),
        ]);
        yield return new CovNotificationMultiple(4, Dev, 0, null, []);
        yield return new PrivateTransfer(260, 1, null);
        yield return new PrivateTransfer(260, 1, [BacnetValue.Unsigned(5), BacnetValue.String("x")]);
        yield return new TextMessageRequest(Dev, null, null, MessagePriority.Normal, BacnetCharacterString.Utf8("Hello"));
        yield return new TextMessageRequest(Dev, 7, null, MessagePriority.Urgent, BacnetCharacterString.Utf8("Fire"));
        yield return new TextMessageRequest(Dev, null, BacnetCharacterString.Utf8("ops"), MessagePriority.Normal, BacnetCharacterString.Utf8("x"));
        yield return new WriteGroupRequest(1, 8, [new GroupChannelValue(1, null, BacnetValue.Real(50)), new GroupChannelValue(2, 3, new BacnetValue.ConstructedValue(0, [new BacnetValue.ContextValue(0, [1])]))], true);
        yield return new WhoAmI(260, BacnetCharacterString.Utf8("Model X"), BacnetCharacterString.Utf8("SN-001"));
        yield return new YouAre(260, BacnetCharacterString.Utf8("Model X"), BacnetCharacterString.Utf8("SN-001"), Dev, [0x0A]);
        yield return new YouAre(260, BacnetCharacterString.Utf8("Model X"), BacnetCharacterString.Utf8("SN-001"), null, [0x0A]);
        yield return new VtOpenRequest(VtClass.DecVt100, 1);
        yield return new VtSessionIds([1, 2, 255]);
        yield return new VtDataRequest(1, [0x1B, 0x5B], true);
        yield return new VtDataAck(true, null);
        yield return new VtDataAck(false, 12);
        yield return new ElementError(new BacnetError(ErrorClass.Resources, ErrorCode.NoSpaceToAddListElement), 3);
        yield return new WritePropertyMultipleError(ValueOutOfRange, new ObjectPropertyReference(Ai1, PropertyIdentifier.PresentValue));
        yield return new PrivateTransferError(new BacnetError(ErrorClass.Services, ErrorCode.ValueOutOfRange), 260, 1, [BacnetValue.Unsigned(9)]);
        yield return new VtCloseError(new BacnetError(ErrorClass.Services, ErrorCode.ValueOutOfRange), [4]);
        yield return new AuditNotificationRequest(
        [
            new AuditNotification(BacnetRecipient.OfDevice(Dev), AuditOperation.Write, BacnetRecipient.OfAddress(5, [0x0A]))
            {
                SourceTimestamp = BacnetTimeStamp.OfDateTime(Noon),
                TargetTimestamp = BacnetTimeStamp.OfSequence(9),
                SourceObject = Dev,
                SourceComment = BacnetCharacterString.Utf8("tech"),
                TargetComment = BacnetCharacterString.Utf8("setpoint"),
                InvokeId = 4,
                SourceUserId = 1000,
                SourceUserRole = 2,
                TargetObject = Ai1,
                TargetProperty = new PropertyReference(PropertyIdentifier.PresentValue),
                TargetPriority = 8,
                TargetValue = [BacnetValue.Real(22)],
                CurrentValue = [BacnetValue.Real(21)],
                Result = ValueOutOfRange,
            },
            new AuditNotification(BacnetRecipient.OfDevice(Dev), AuditOperation.Delete, BacnetRecipient.OfDevice(Dev)),
        ]);
        var log = new ObjectIdentifier(ObjectType.AuditLog, 1);
        yield return new AuditLogQueryRequest(log, new AuditQueryByTarget(Dev)
        {
            Address = BacnetRecipient.OfAddress(5, [0x0A]), Object = Ai1, Property = PropertyIdentifier.PriorityArray, ArrayIndex = 8, Priority = 8,
            Operations = AuditLogQueryParameters.Flags([AuditOperation.Write, AuditOperation.Delete]), SuccessfulOnly = true,
        }, 100, 50);
        yield return new AuditLogQueryRequest(log, new AuditQueryByTarget(Dev), null, 1);
        yield return new AuditLogQueryRequest(log, new AuditQueryBySource(Dev) { Address = BacnetRecipient.OfAddress(0, [127, 0, 0, 1, 0xBA, 0xC0]), Object = Ai1 }, null, 50);
        yield return new AuditLogQueryRequest(log, new AuditQueryBySource(Dev) { Operations = AuditLogQueryParameters.Flags([AuditOperation.Create]), SuccessfulOnly = true }, 7, 10);
        yield return new AuditLogQueryAck(log,
        [
            new AuditLogRecordResult(1, AuditLogRecord.Of(Noon, new AuditNotification(BacnetRecipient.OfAddress(0, [127, 0, 0, 1, 0xBA, 0xC0]), AuditOperation.Write, BacnetRecipient.OfDevice(Dev))
            {
                TargetObject = Ai1, TargetProperty = new PropertyReference(PropertyIdentifier.PresentValue), TargetPriority = 8, TargetValue = [BacnetValue.Real(22)],
            })),
            new AuditLogRecordResult(2, new AuditLogRecord(Noon, AuditLogDatumKind.TimeChange) { TimeChange = 3600 }),
            new AuditLogRecordResult(3, new AuditLogRecord(Noon, AuditLogDatumKind.LogStatus) { LogStatus = new BacnetBitString([false, true, false]) }),
        ], false);
        yield return new AuditLogQueryAck(log, [], true);
        yield return new SubscribeCovPropertyMultipleError(ValueOutOfRange, Ai1, new PropertyReference(PropertyIdentifier.PresentValue), new BacnetError(ErrorClass.Object, ErrorCode.UnknownObject));
    }

    [Fact]
    public void Every_new_service_round_trips()
    {
        foreach (var sample in Samples())
        {
            RoundTrip((dynamic)sample);
        }
    }

    private static void RoundTrip<T>(T service)
        where T : IBacnetService<T>
    {
        var bytes = ServiceCodec.Encode(service);
        var back = ServiceCodec.Decode<T>(bytes);
        Assert.True(back.Success, $"{typeof(T).Name}: {back.Error}");
        Assert.Equal(service, back.Value);
        Assert.Equal(Hex.Of(bytes), Hex.Of(ServiceCodec.Encode(back.Value!)));
    }

    [Fact]
    public void Atomic_read_file_stream_request_bytes()
    {
        var bytes = ServiceCodec.Encode(new AtomicReadFileRequest(File1, false, 0, 27));
        Assert.Equal("C4028000010E3100211B0F", Hex.Of(bytes));
    }

    [Fact]
    public void Read_range_by_position_bytes()
    {
        var req = new ReadRangeRequest(Trend1, PropertyIdentifier.LogBuffer, null, new(ReadRangeRequest.RangeKind.ByPosition, 1, null, 10));
        Assert.Equal("0C0500000119833E2101310A3F", Hex.Of(ServiceCodec.Encode(req)));
    }

    [Fact]
    public void Read_range_deprecated_by_time_is_reported()
    {
        var r = ServiceCodec.Decode<ReadRangeRequest>(Hex.Parse("0C 05 00 00 01 19 83 4E 4F"));
        Assert.False(r.Success);
        Assert.Equal(7, r.Error!.Offset);
        Assert.Contains("deprecated", r.Error.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Write_property_multiple_error_pdu_decodes_constructed_error()
    {
        // Error PDU, invoke ID 3, WritePropertyMultiple: [0]{property, value-out-of-range} [1]{AI:1 present-value}
        var pdu = Assert.IsType<ErrorPdu>(Apdu.Decode(Hex.Parse("50 03 10 0E 91 02 91 25 0F 1E 0C 00 00 00 01 19 55 1F")).ValueOrThrow());
        var err = Assert.IsType<WritePropertyMultipleError>(ServiceRegistry.Decode(pdu).ValueOrThrow());
        Assert.Equal(ValueOutOfRange, err.Error);
        Assert.Equal(new ObjectPropertyReference(Ai1, PropertyIdentifier.PresentValue), err.FirstFailedWrite);
    }

    [Fact]
    public void Basic_error_still_used_for_other_services()
    {
        var pdu = Assert.IsType<ErrorPdu>(Apdu.Decode(Hex.Parse("50 03 0C 91 01 91 1F")).ValueOrThrow());
        Assert.Equal(new BacnetError(ErrorClass.Object, ErrorCode.UnknownObject), ServiceRegistry.Decode(pdu).ValueOrThrow());
    }

    [Theory]
    [InlineData(ConfirmedService.CreateObject, "0E 91 03 91 13 0F 19 03", typeof(ElementError))]
    [InlineData(ConfirmedService.AddListElement, "0E 91 03 91 13 0F 19 03", typeof(ElementError))]
    [InlineData(ConfirmedService.ConfirmedPrivateTransfer, "0E 91 05 91 25 0F 1A 01 04 29 01", typeof(PrivateTransferError))]
    [InlineData(ConfirmedService.VtClose, "0E 91 05 91 25 0F", typeof(VtCloseError))]
    public void Error_pdu_picks_decoder_by_service(ConfirmedService service, string body, Type expected)
    {
        var pdu = new ErrorPdu(1, service) { ServiceData = Hex.Parse(body) };
        Assert.IsType(expected, ServiceRegistry.Decode(pdu).ValueOrThrow());
    }

    [Fact]
    public void Registry_decodes_every_registered_service()
    {
        var confirmed = new (ConfirmedService, object)[]
        {
            (ConfirmedService.ReadRange, new ReadRangeRequest(Trend1, PropertyIdentifier.LogBuffer, null, null)),
            (ConfirmedService.AtomicReadFile, new AtomicReadFileRequest(File1, false, 0, 1)),
            (ConfirmedService.CreateObject, new CreateObjectRequest(ObjectType.AnalogValue, null, null)),
            (ConfirmedService.DeleteObject, new ObjectIdentifierBody(Ai1)),
            (ConfirmedService.GetAlarmSummary, new EmptyBody()),
            (ConfirmedService.VtClose, new VtSessionIds([1])),
        };
        foreach (var (service, body) in confirmed)
        {
            var pdu = ConfirmedRequestPdu.Create(1, service, ServiceCodec.Encode((dynamic)body));
            var decoded = ServiceRegistry.Decode(pdu);
            Assert.True(decoded.Success, $"{service}: {decoded.Error}");
            Assert.Equal(body, decoded.Value);
        }

        var whoAmI = new WhoAmI(260, BacnetCharacterString.Utf8("M"), BacnetCharacterString.Utf8("S"));
        var u = new UnconfirmedRequestPdu(UnconfirmedService.WhoAmI) { ServiceData = ServiceCodec.Encode(whoAmI) };
        Assert.Equal(whoAmI, ServiceRegistry.Decode(u).ValueOrThrow());
    }

    [Fact]
    public void File_record_count_mismatch_is_an_error()
    {
        // AtomicWriteFile record access: start 0, record count 2, but one record follows.
        var r = ServiceCodec.Decode<AtomicWriteFileRequest>(Hex.Parse("C4 02 80 00 01 1E 31 00 21 02 61 41 1F"));
        Assert.False(r.Success);
        Assert.Contains("record count 2", r.Error!.Reason, StringComparison.Ordinal);
    }

    /// <summary>Mutated encodings of every sample must never throw from the typed decoders.</summary>
    [Fact]
    public void New_decoders_never_throw_on_garbage()
    {
        var rng = new Random(20261203);
        var seeds = Samples().Select(s => (Type: s.GetType(), Bytes: (byte[])ServiceCodec.Encode((dynamic)s))).ToList();
        var decoders = seeds.Select(s => s.Type).Distinct().Select(MakeDecoder).ToList();
        for (var i = 0; i < 20_000; i++)
        {
            var input = (byte[])seeds[rng.Next(seeds.Count)].Bytes.Clone();
            for (var m = rng.Next(1, 4); m > 0 && input.Length > 0; m--)
            {
                input[rng.Next(input.Length)] = (byte)rng.Next(256);
            }

            if (rng.Next(4) == 0)
            {
                input = input[..rng.Next(input.Length + 1)];
            }

            foreach (var decode in decoders)
            {
                decode(input);
            }
        }
    }

    private static Action<byte[]> MakeDecoder(Type t)
    {
        var method = typeof(ServiceCodec).GetMethods().Single(m => m.Name == nameof(ServiceCodec.Decode) && m.IsGenericMethodDefinition).MakeGenericMethod(t);
        return data => method.Invoke(null, [(ReadOnlyMemory<byte>)data, 0]);
    }
}
