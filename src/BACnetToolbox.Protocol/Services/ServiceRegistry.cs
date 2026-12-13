using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Encoding;

namespace BACnetToolbox.Protocol.Services;

/// <summary>
/// Finds the right service type for an APDU and decodes its body. Services without a typed decoder
/// yet return a failure that says so; the raw tag tree (<see cref="TagTree"/>) still works for them.
/// </summary>
public static class ServiceRegistry
{
    private delegate DecodeResult<object> Decoder(ReadOnlyMemory<byte> data, int offset);

    private static readonly Dictionary<ConfirmedService, Decoder> ConfirmedRequests = new()
    {
        [ConfirmedService.ReadProperty] = Wrap<ReadPropertyRequest>,
        [ConfirmedService.ReadPropertyMultiple] = Wrap<ReadPropertyMultipleRequest>,
        [ConfirmedService.WriteProperty] = Wrap<WritePropertyRequest>,
        [ConfirmedService.WritePropertyMultiple] = Wrap<WritePropertyMultipleRequest>,
        [ConfirmedService.SubscribeCov] = Wrap<SubscribeCovRequest>,
        [ConfirmedService.ConfirmedCovNotification] = Wrap<CovNotification>,
        [ConfirmedService.DeviceCommunicationControl] = Wrap<DeviceCommunicationControlRequest>,
        [ConfirmedService.ReinitializeDevice] = Wrap<ReinitializeDeviceRequest>,
        [ConfirmedService.AcknowledgeAlarm] = Wrap<AcknowledgeAlarmRequest>,
        [ConfirmedService.ConfirmedEventNotification] = Wrap<EventNotification>,
        [ConfirmedService.GetAlarmSummary] = Wrap<EmptyBody>,
        [ConfirmedService.GetEnrollmentSummary] = Wrap<GetEnrollmentSummaryRequest>,
        [ConfirmedService.GetEventInformation] = Wrap<GetEventInformationRequest>,
        [ConfirmedService.LifeSafetyOperation] = Wrap<LifeSafetyOperationRequest>,
        [ConfirmedService.SubscribeCovProperty] = Wrap<SubscribeCovPropertyRequest>,
        [ConfirmedService.SubscribeCovPropertyMultiple] = Wrap<SubscribeCovPropertyMultipleRequest>,
        [ConfirmedService.ConfirmedCovNotificationMultiple] = Wrap<CovNotificationMultiple>,
        [ConfirmedService.AtomicReadFile] = Wrap<AtomicReadFileRequest>,
        [ConfirmedService.AtomicWriteFile] = Wrap<AtomicWriteFileRequest>,
        [ConfirmedService.AddListElement] = Wrap<ListElementRequest>,
        [ConfirmedService.RemoveListElement] = Wrap<ListElementRequest>,
        [ConfirmedService.CreateObject] = Wrap<CreateObjectRequest>,
        [ConfirmedService.DeleteObject] = Wrap<ObjectIdentifierBody>,
        [ConfirmedService.ReadRange] = Wrap<ReadRangeRequest>,
        [ConfirmedService.ConfirmedPrivateTransfer] = Wrap<PrivateTransfer>,
        [ConfirmedService.ConfirmedTextMessage] = Wrap<TextMessageRequest>,
        [ConfirmedService.VtOpen] = Wrap<VtOpenRequest>,
        [ConfirmedService.VtClose] = Wrap<VtSessionIds>,
        [ConfirmedService.VtData] = Wrap<VtDataRequest>,
        [ConfirmedService.ConfirmedAuditNotification] = Wrap<AuditNotificationRequest>,
        [ConfirmedService.AuditLogQuery] = Wrap<AuditLogQueryRequest>,
    };

    private static readonly Dictionary<ConfirmedService, Decoder> ComplexAcks = new()
    {
        [ConfirmedService.ReadProperty] = Wrap<ReadPropertyAck>,
        [ConfirmedService.ReadPropertyMultiple] = Wrap<ReadPropertyMultipleAck>,
        [ConfirmedService.ReadRange] = Wrap<ReadRangeAck>,
        [ConfirmedService.GetAlarmSummary] = Wrap<GetAlarmSummaryAck>,
        [ConfirmedService.GetEnrollmentSummary] = Wrap<GetEnrollmentSummaryAck>,
        [ConfirmedService.GetEventInformation] = Wrap<GetEventInformationAck>,
        [ConfirmedService.AtomicReadFile] = Wrap<AtomicReadFileAck>,
        [ConfirmedService.AtomicWriteFile] = Wrap<AtomicWriteFileAck>,
        [ConfirmedService.CreateObject] = Wrap<ObjectIdentifierBody>,
        [ConfirmedService.ConfirmedPrivateTransfer] = Wrap<PrivateTransfer>,
        [ConfirmedService.VtOpen] = Wrap<VtSessionIds>,
        [ConfirmedService.VtData] = Wrap<VtDataAck>,
        [ConfirmedService.AuditLogQuery] = Wrap<AuditLogQueryAck>,
    };

    /// <summary>Services whose Error PDU carries a constructed error; all others use the basic Error.</summary>
    private static readonly Dictionary<ConfirmedService, Decoder> Errors = new()
    {
        [ConfirmedService.CreateObject] = Wrap<ElementError>,
        [ConfirmedService.AddListElement] = Wrap<ElementError>,
        [ConfirmedService.RemoveListElement] = Wrap<ElementError>,
        [ConfirmedService.WritePropertyMultiple] = Wrap<WritePropertyMultipleError>,
        [ConfirmedService.ConfirmedPrivateTransfer] = Wrap<PrivateTransferError>,
        [ConfirmedService.VtClose] = Wrap<VtCloseError>,
        [ConfirmedService.SubscribeCovPropertyMultiple] = Wrap<SubscribeCovPropertyMultipleError>,
    };

    private static readonly Dictionary<UnconfirmedService, Decoder> Unconfirmed = new()
    {
        [UnconfirmedService.WhoIs] = Wrap<WhoIs>,
        [UnconfirmedService.IAm] = Wrap<IAm>,
        [UnconfirmedService.WhoHas] = Wrap<WhoHas>,
        [UnconfirmedService.IHave] = Wrap<IHave>,
        [UnconfirmedService.UnconfirmedCovNotification] = Wrap<CovNotification>,
        [UnconfirmedService.TimeSynchronization] = Wrap<TimeSynchronization>,
        [UnconfirmedService.UtcTimeSynchronization] = Wrap<TimeSynchronization>,
        [UnconfirmedService.UnconfirmedEventNotification] = Wrap<EventNotification>,
        [UnconfirmedService.UnconfirmedPrivateTransfer] = Wrap<PrivateTransfer>,
        [UnconfirmedService.UnconfirmedTextMessage] = Wrap<TextMessageRequest>,
        [UnconfirmedService.WriteGroup] = Wrap<WriteGroupRequest>,
        [UnconfirmedService.UnconfirmedCovNotificationMultiple] = Wrap<CovNotificationMultiple>,
        [UnconfirmedService.WhoAmI] = Wrap<WhoAmI>,
        [UnconfirmedService.YouAre] = Wrap<YouAre>,
        [UnconfirmedService.UnconfirmedAuditNotification] = Wrap<AuditNotificationRequest>,
    };

    /// <summary>
    /// Decode the service body of <paramref name="apdu"/>. PDUs with no body (SimpleACK, SegmentACK,
    /// Reject, Abort) and segments other than a complete message return null.
    /// </summary>
    public static DecodeResult<object?> Decode(Apdu apdu)
    {
        Decoder? decoder = apdu switch
        {
            ConfirmedRequestPdu { Segmented: true } => null,
            ComplexAckPdu { Segmented: true } => null,
            ConfirmedRequestPdu c => ConfirmedRequests.GetValueOrDefault(c.Service),
            ComplexAckPdu c => ComplexAcks.GetValueOrDefault(c.Service),
            UnconfirmedRequestPdu u => Unconfirmed.GetValueOrDefault(u.Service),
            ErrorPdu e => Errors.GetValueOrDefault(e.Service, Wrap<BacnetError>),
            _ => null,
        };

        if (decoder is null)
        {
            return apdu switch
            {
                ConfirmedRequestPdu { Segmented: true } or ComplexAckPdu { Segmented: true } =>
                    DecodeResult<object?>.Fail(apdu.ServiceDataOffset, "segment of a larger message; reassemble before decoding"),
                ConfirmedRequestPdu or ComplexAckPdu or UnconfirmedRequestPdu =>
                    DecodeResult<object?>.Fail(apdu.ServiceDataOffset, $"no typed decoder for {Describe(apdu)} yet"),
                _ => DecodeResult<object?>.Ok(null),
            };
        }

        var result = decoder(apdu.ServiceData, apdu.ServiceDataOffset);
        return new DecodeResult<object?>(result.Value, result.Error);
    }

    public static string Describe(Apdu apdu) => apdu switch
    {
        ConfirmedRequestPdu c => $"{BacnetNames.Of(c.Service)}-request",
        ComplexAckPdu c => $"{BacnetNames.Of(c.Service)}-ack",
        SimpleAckPdu c => $"{BacnetNames.Of(c.Service)}-simple-ack",
        UnconfirmedRequestPdu u => BacnetNames.Of(u.Service),
        ErrorPdu e => $"{BacnetNames.Of(e.Service)}-error",
        RejectPdu r => $"reject ({BacnetNames.Of(r.Reason)})",
        AbortPdu a => $"abort ({BacnetNames.Of(a.Reason)})",
        SegmentAckPdu s => s.NegativeAck ? "segment-nak" : "segment-ack",
        _ => apdu.Type.ToString(),
    };

    private static DecodeResult<object> Wrap<T>(ReadOnlyMemory<byte> data, int offset)
        where T : IBacnetService<T>
    {
        var r = ServiceCodec.Decode<T>(data, offset);
        return new DecodeResult<object>(r.Value, r.Error);
    }
}
