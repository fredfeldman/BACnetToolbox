using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Encoding;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Protocol.Tests;

public class MessageTests
{
    /// <summary>
    /// ReadProperty of Analog Input 5 Present_Value with a Real answer of 72.3, as in the [135 Annex F]
    /// ReadProperty example. Service bytes follow §20/§21; check the header octets against the purchased
    /// Annex F text.
    /// </summary>
    [Fact]
    public void ReadProperty_request_and_ack()
    {
        var requestBytes = Hex.Parse("00 00 01 0C 0C 00 00 00 05 19 55");
        var apdu = Assert.IsType<ConfirmedRequestPdu>(Apdu.Decode(requestBytes).ValueOrThrow());
        Assert.Equal(ConfirmedService.ReadProperty, apdu.Service);
        Assert.Equal(1, apdu.InvokeId);
        Assert.Equal(50, apdu.MaxApduAccepted);
        var req = Assert.IsType<ReadPropertyRequest>(ServiceRegistry.Decode(apdu).ValueOrThrow());
        Assert.Equal(new ReadPropertyRequest(new ObjectIdentifier(ObjectType.AnalogInput, 5), PropertyIdentifier.PresentValue), req);

        var rebuilt = ConfirmedRequestPdu.Create(1, ConfirmedService.ReadProperty, ServiceCodec.Encode(req), maxApdu: 50).Encode();
        Assert.Equal(Hex.Of(requestBytes), Hex.Of(rebuilt));

        var ackBytes = Hex.Parse("30 01 0C 0C 00 00 00 05 19 55 3E 44 42 90 99 9A 3F");
        var ackPdu = Assert.IsType<ComplexAckPdu>(Apdu.Decode(ackBytes).ValueOrThrow());
        var ack = Assert.IsType<ReadPropertyAck>(ServiceRegistry.Decode(ackPdu).ValueOrThrow());
        Assert.Equal(72.3f, Assert.IsType<BacnetValue.RealValue>(Assert.Single(ack.Value)).Value);
        Assert.Equal(Hex.Of(ackBytes), Hex.Of(new ComplexAckPdu(false, false, 1, null, null, ConfirmedService.ReadProperty) { ServiceData = ServiceCodec.Encode(ack) }.Encode()));
    }

    [Fact]
    public void Global_who_is_with_npdu()
    {
        var bytes = Hex.Parse("01 20 FF FF 00 FF 10 08");
        var npdu = Npdu.Decode(bytes).ValueOrThrow();
        Assert.True(npdu.Destination!.IsGlobalBroadcast);
        Assert.True(npdu.Destination.IsBroadcast);
        Assert.Equal((byte)255, npdu.HopCount);
        Assert.Equal(6, npdu.PayloadOffset);

        var apdu = Assert.IsType<UnconfirmedRequestPdu>(Apdu.Decode(npdu.Payload, npdu.PayloadOffset).ValueOrThrow());
        Assert.Equal(UnconfirmedService.WhoIs, apdu.Service);
        Assert.Equal(new WhoIs(), ServiceRegistry.Decode(apdu).ValueOrThrow());
        Assert.Equal(Hex.Of(bytes), Hex.Of(npdu.Encode()));
    }

    [Fact]
    public void I_am()
    {
        var body = Hex.Parse("C4 02 00 04 D2 22 05 C4 91 00 22 01 04");
        var iam = ServiceCodec.Decode<IAm>(body).ValueOrThrow();
        Assert.Equal(new IAm(new ObjectIdentifier(ObjectType.Device, 1234), 1476, Segmentation.SegmentedBoth, 260), iam);
        Assert.Equal(Hex.Of(body), Hex.Of(ServiceCodec.Encode(iam)));
    }

    [Fact]
    public void Read_property_multiple_request()
    {
        var body = Hex.Parse("0C 00 00 00 10 1E 09 55 09 67 1F");
        var rpm = ServiceCodec.Decode<ReadPropertyMultipleRequest>(body).ValueOrThrow();
        var spec = Assert.Single(rpm.Specifications);
        Assert.Equal(new ObjectIdentifier(ObjectType.AnalogInput, 16), spec.ObjectId);
        Assert.Equal([new PropertyReference(PropertyIdentifier.PresentValue), new PropertyReference(PropertyIdentifier.Reliability)], spec.Properties);
        Assert.Equal(Hex.Of(body), Hex.Of(ServiceCodec.Encode(rpm)));
    }

    [Fact]
    public void Read_property_multiple_ack_with_value_and_error()
    {
        var ack = new ReadPropertyMultipleAck(
        [
            new ReadAccessResult(new ObjectIdentifier(ObjectType.AnalogInput, 16),
            [
                new ReadResult(PropertyIdentifier.PresentValue, null, [BacnetValue.Real(21.5f)], null),
                new ReadResult(PropertyIdentifier.Reliability, null, null, new BacnetError(ErrorClass.Property, ErrorCode.UnknownProperty)),
            ]),
        ]);
        var bytes = ServiceCodec.Encode(ack);
        Assert.Equal("0C000000101E29554E4441AC00004F29675E910291205F1F", Hex.Of(bytes));
        Assert.Equal(ack, ServiceCodec.Decode<ReadPropertyMultipleAck>(bytes).ValueOrThrow());
    }

    [Fact]
    public void Error_reject_abort()
    {
        var err = Assert.IsType<ErrorPdu>(Apdu.Decode(Hex.Parse("50 07 0F 91 02 91 28")).ValueOrThrow());
        Assert.Equal(ConfirmedService.WriteProperty, err.Service);
        Assert.Equal(new BacnetError(ErrorClass.Property, ErrorCode.WriteAccessDenied), ServiceRegistry.Decode(err).ValueOrThrow());
        Assert.Equal("write-property-error", ServiceRegistry.Describe(err));

        var rej = Assert.IsType<RejectPdu>(Apdu.Decode(Hex.Parse("60 07 09")).ValueOrThrow());
        Assert.Equal(RejectReason.UnrecognizedService, rej.Reason);

        var abort = Assert.IsType<AbortPdu>(Apdu.Decode(Hex.Parse("71 07 04")).ValueOrThrow());
        Assert.True(abort.FromServer);
        Assert.Equal(AbortReason.SegmentationNotSupported, abort.Reason);
        Assert.Equal("abort (segmentation-not-supported)", ServiceRegistry.Describe(abort));
    }

    [Fact]
    public void Segmented_confirmed_request_header()
    {
        var bytes = Hex.Parse("0E 75 01 00 04 0F AA BB");
        var pdu = Assert.IsType<ConfirmedRequestPdu>(Apdu.Decode(bytes).ValueOrThrow());
        Assert.True(pdu.Segmented && pdu.MoreFollows && pdu.SegmentedResponseAccepted);
        Assert.Equal(65, pdu.MaxSegmentsAccepted);
        Assert.Equal(1476, pdu.MaxApduAccepted);
        Assert.Equal((byte)0, pdu.SequenceNumber);
        Assert.Equal((byte)4, pdu.ProposedWindowSize);
        Assert.Equal(ConfirmedService.WriteProperty, pdu.Service);
        Assert.Equal("AABB", Hex.Of(pdu.ServiceData.Span));
        Assert.Equal(Hex.Of(bytes), Hex.Of(pdu.Encode()));
        Assert.False(ServiceRegistry.Decode(pdu).Success);
    }

    [Fact]
    public void Segment_ack()
    {
        var pdu = Assert.IsType<SegmentAckPdu>(Apdu.Decode(Hex.Parse("43 05 02 04")).ValueOrThrow());
        Assert.True(pdu.NegativeAck);
        Assert.True(pdu.FromServer);
        Assert.Equal(Hex.Parse("43 05 02 04"), pdu.Encode());
    }

    [Fact]
    public void Routed_npdu_with_source_and_destination()
    {
        var bytes = Hex.Parse("01 2C 00 05 01 0A 00 06 01 0B FE 00 05 01 0C 0C 00 00 00 05 19 55");
        var npdu = Npdu.Decode(bytes, baseOffset: 4).ValueOrThrow();
        Assert.Equal(new NetworkAddress(5, [0x0A]), npdu.Destination);
        Assert.Equal(new NetworkAddress(6, [0x0B]), npdu.Source);
        Assert.Equal((byte)0xFE, npdu.HopCount);
        Assert.True(npdu.ExpectingReply);
        Assert.Equal(4 + 11, npdu.PayloadOffset);
        Assert.Empty(npdu.Warnings);
        Assert.Equal(Hex.Of(bytes), Hex.Of(npdu.Encode()));
    }

    [Fact]
    public void Network_layer_message()
    {
        var bytes = Hex.Parse("01 80 01 00 05 00 06");
        var npdu = Npdu.Decode(bytes).ValueOrThrow();
        Assert.True(npdu.IsNetworkMessage);
        Assert.Equal(NetworkMessageType.IAmRouterToNetwork, npdu.MessageType);
        Assert.Equal("00050006", Hex.Of(npdu.Payload.Span));
        Assert.Equal(Hex.Of(bytes), Hex.Of(npdu.Encode()));
    }

    [Fact]
    public void Reserved_bits_are_warnings_not_failures()
    {
        var npdu = Npdu.Decode(Hex.Parse("01 40 10 08")).ValueOrThrow();
        Assert.Single(npdu.Warnings);
        var apdu = Apdu.Decode(Hex.Parse("13 08")).ValueOrThrow();
        Assert.Single(apdu.Warnings);
    }

    [Theory]
    [InlineData("02 00", 0, "protocol version 2")]
    [InlineData("01 20 FF FF", 2, "DNET/DLEN truncated")]
    [InlineData("01 20 FF FF 06 01 02", 5, "DADR truncated")]
    [InlineData("01 20 FF FF 00", 5, "hop count missing")]
    public void Bad_npdu_reports_offset(string hex, int offset, string reason)
    {
        var r = Npdu.Decode(Hex.Parse(hex));
        Assert.False(r.Success);
        Assert.Equal(offset, r.Error!.Offset);
        Assert.Contains(reason, r.Error.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Truncated_service_reports_offset()
    {
        // ReadProperty request with the property identifier cut off, inside an NPDU at offset 2.
        var r = ServiceCodec.Decode<ReadPropertyRequest>(Hex.Parse("0C 00 00 00 05 19"), baseOffset: 6);
        Assert.False(r.Success);
        Assert.Equal(11, r.Error!.Offset);
    }

    [Fact]
    public void Trailing_octets_are_an_error()
    {
        var r = ServiceCodec.Decode<ReadPropertyRequest>(Hex.Parse("0C 00 00 00 05 19 55 FF"));
        Assert.False(r.Success);
        Assert.Contains("unexpected octets", r.Error!.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Tag_tree_decodes_unknown_service_and_marks_errors()
    {
        var ok = TagTree.Decode(Hex.Parse("0C 00 00 00 05 19 55 3E 44 42 90 99 9A 3F"));
        Assert.True(ok.Success);
        Assert.Equal(3, ok.Nodes.Count);
        Assert.Single(ok.Nodes[2].Children);

        var bad = TagTree.Decode(Hex.Parse("0C 00 00 00 05 3E 44 42 90"), baseOffset: 10);
        Assert.False(bad.Success);
        Assert.Equal(16, bad.Errors[0].Offset);
    }
}
