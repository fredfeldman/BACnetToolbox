using BACnetToolbox.Datalink.Bip6;
using BACnetToolbox.Datalink.Sc;
using BACnetToolbox.Protocol;

namespace BACnetToolbox.Datalink.Tests;

/// <summary>BVLC-SC [135 Annex AB.2] and BVLL6 [135 Annex U.2] codecs, byte for byte.</summary>
public sealed class ScAndIpv6CodecTests
{
    private static readonly Vmac A = Vmac.Parse("02:11:22:33:44:55");
    private static readonly Vmac B = Vmac.Parse("12:AA:BB:CC:DD:EE");

    [Fact]
    public void Encapsulated_npdu_with_both_vmacs()
    {
        var m = ScMessage.Npdu(0x1234, new byte[] { 0x01, 0x20 }, B, A);
        var raw = m.Encode();
        Assert.Equal("01" + "0C" + "1234" + "021122334455" + "12AABBCCDDEE" + "0120", Convert.ToHexString(raw));
        var back = ScMessage.Decode(raw).Value!;
        Assert.Equal(A, back.Originating);
        Assert.Equal(B, back.Destination);
        Assert.Equal(16, back.PayloadOffset);
        Assert.Equal("0120", Convert.ToHexString(back.Payload.Span));
    }

    [Fact]
    public void Connect_request_layout()
    {
        var uuid = Guid.Parse("00112233-4455-6677-8899-aabbccddeeff");
        var raw = ScMessage.ConnectRequest(1, new ScConnectPayload(A, uuid, 1600, 1497)).Encode();
        Assert.Equal("06000001" + "021122334455" + "00112233445566778899AABBCCDDEEFF" + "0640" + "05D9", Convert.ToHexString(raw));
        var c = ScMessage.Decode(raw).Value!.Connect!;
        Assert.Equal(uuid, c.DeviceUuid);
        Assert.Equal(A, c.Vmac);
        Assert.Equal(1497, c.MaxNpduLength);
    }

    [Fact]
    public void Result_nak_round_trips_with_details()
    {
        var raw = ScMessage.Nak(ScFunction.ConnectRequest, 7, ErrorCode.NodeDuplicateVmac, "in use").Encode();
        Assert.Equal("00000007" + "06" + "01" + "00" + "0007" + "0097" + Convert.ToHexString("in use"u8), Convert.ToHexString(raw));
        var r = ScMessage.Decode(raw).Value!.Result!;
        Assert.True(r.Nak);
        Assert.Equal(ErrorClass.Communication, r.ErrorClass);
        Assert.Equal(ErrorCode.NodeDuplicateVmac, r.ErrorCode);
        Assert.Equal("in use", r.Details);
    }

    [Fact]
    public void Header_options_chain_with_data()
    {
        var m = new ScMessage(ScFunction.EncapsulatedNpdu, 2)
        {
            Destination = Vmac.Broadcast,
            DestinationOptions = [new ScHeaderOption(ScHeaderOption.SecurePath, false), new ScHeaderOption(ScHeaderOption.Proprietary, true, new byte[] { 0x01, 0x02, 0x03 })],
            Payload = new byte[] { 0x01, 0x00 },
        };
        var raw = m.Encode();
        // Secure Path: more-options set, no data; proprietary: must-understand + data flag, length 3.
        Assert.Equal("01060002" + "FFFFFFFFFFFF" + "81" + "7F0003010203" + "0100", Convert.ToHexString(raw));
        var back = ScMessage.Decode(raw).Value!;
        Assert.Equal(2, back.DestinationOptions.Count);
        Assert.True(back.DestinationOptions[1].MustUnderstand);
        Assert.Equal("010203", Convert.ToHexString(back.DestinationOptions[1].Data!.Value.Span));
        Assert.True(back.Destination!.Value.IsBroadcast);
    }

    [Fact]
    public void Advertisement_and_address_resolution_ack()
    {
        var adv = new ScMessage(ScFunction.Advertisement, 3) { Advertisement = new ScAdvertisement(ScHubConnectionStatus.ConnectedToFailover, true, 1600, 1497) };
        Assert.Equal("04000003" + "02" + "01" + "0640" + "05D9", Convert.ToHexString(adv.Encode()));
        var ack = new ScMessage(ScFunction.AddressResolutionAck, 4) { Uris = ["wss://a:1/", "wss://b:2/"] };
        Assert.Equal(["wss://a:1/", "wss://b:2/"], ScMessage.Decode(ack.Encode()).Value!.Uris!);
    }

    [Theory]
    [InlineData("0A00", ErrorCode.MessageIncomplete)] // short header
    [InlineData("0A100001", ErrorCode.HeaderEncodingError)] // reserved control bit
    [InlineData("0A000001FF", ErrorCode.UnexpectedData)] // heartbeat with payload
    [InlineData("06000001021122", ErrorCode.MessageIncomplete)] // connect-request cut short
    [InlineData("01000001", ErrorCode.PayloadExpected)] // encapsulated NPDU without NPDU
    [InlineData("1F000001", ErrorCode.BvlcFunctionUnknown)]
    [InlineData("0102000181", ErrorCode.MessageIncomplete)] // option list says "more" but ends
    public void Malformed_messages_name_the_nak_code(string hex, ErrorCode code)
    {
        Assert.False(ScMessage.TryDecode(Convert.FromHexString(hex), out _, out var error));
        Assert.Equal(code, error!.Code);
    }

    [Fact]
    public void Random_vmacs_are_local_unicast()
    {
        for (var i = 0; i < 50; i++)
        {
            Assert.Equal(0x02, Vmac.Random().ToMac()[0] & 0x0F);
        }
    }

    [Fact]
    public void Bvll6_unicast_and_resolution()
    {
        var src = new Vmac6(0x0003E9);
        var dst = new Vmac6(0x0007D0);
        var raw = Bvlc6Message.Unicast(src, dst, new byte[] { 0x01, 0x00 }).Encode();
        Assert.Equal("8201000C" + "0003E9" + "0007D0" + "0100", Convert.ToHexString(raw));
        var back = Bvlc6Message.Decode(raw).Value!;
        Assert.Equal(dst, back.Destination);
        Assert.Equal(10, back.NpduOffset);

        Assert.Equal("820300" + "0A" + "0003E9" + "0007D0", Convert.ToHexString(Bvlc6Message.Resolve(src, dst).Encode()));
        Assert.Equal("82060007" + "0003E9", Convert.ToHexString(Bvlc6Message.VirtualResolve(src).Encode()));
        Assert.Equal(Bvlc6ResultCode.RegisterForeignDeviceNak, Bvlc6Message.Decode(Bvlc6Message.Result(src, Bvlc6ResultCode.RegisterForeignDeviceNak).Encode()).Value!.ResultCode);
    }

    [Fact]
    public void Bvll6_forwarded_npdu_carries_the_original_address()
    {
        var orig = Bip6Address.From(new System.Net.IPEndPoint(System.Net.IPAddress.Parse("fe80::1"), 47808));
        var m = new Bvlc6Message(Bvlc6Function.ForwardedNpdu, new Vmac6(5)) { Address = orig, Npdu = new byte[] { 0x01, 0x20 } };
        var raw = m.Encode();
        Assert.Equal(4 + 3 + 18 + 2, raw.Length);
        var back = Bvlc6Message.Decode(raw).Value!;
        Assert.Equal(orig, back.Address);
        Assert.Equal("0120", Convert.ToHexString(back.Npdu.Span));
    }

    [Theory]
    [InlineData("810A0007000000", "IPv4")]
    [InlineData("82010008000001", "length")]
    [InlineData("8203000A0003E9", "length")]
    [InlineData("8206000A0003E9000000", "0 octets")]
    public void Bvll6_errors(string hex, string reason)
    {
        var r = Bvlc6Message.Decode(Convert.FromHexString(hex));
        Assert.False(r.Success);
        Assert.Contains(reason, r.Error!.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Bvll6_bbmd_and_foreign_device_messages_round_trip_byte_for_byte()
    {
        var src = new Vmac6(0x0003E9);
        var target = new Vmac6(0x0007D0);
        var orig = Bip6Address.From(new System.Net.IPEndPoint(System.Net.IPAddress.Parse("2001:db8::10"), 47808));
        const string Addr = "20010DB8000000000000000000000010" + "BAC0";

        // Register-Foreign-Device: TTL 300 (0x012C).
        Assert.Equal("82090009" + "0003E9" + "012C", Convert.ToHexString(Bvlc6Message.RegisterForeignDevice(src, 300).Encode()));
        Assert.Equal((ushort)300, Bvlc6Message.Decode(Bvlc6Message.RegisterForeignDevice(src, 300).Encode()).Value!.TimeToLive);

        // Delete-Foreign-Device-Table-Entry: the 18-octet B/IPv6 address.
        var del = Bvlc6Message.DeleteForeignDeviceEntry(src, orig).Encode();
        Assert.Equal("820A0019" + "0003E9" + Addr, Convert.ToHexString(del));
        Assert.Equal(orig, Bvlc6Message.Decode(del).Value!.Address);

        // Distribute-Broadcast-To-Network carries the NPDU after the source VMAC.
        var dbtn = Bvlc6Message.DistributeBroadcast(src, new byte[] { 0x01, 0x20 }).Encode();
        Assert.Equal("820C0009" + "0003E9" + "0120", Convert.ToHexString(dbtn));

        // Forwarded-Address-Resolution: original source VMAC, target VMAC, original source address.
        var far = Bvlc6Message.ForwardedResolve(src, target, orig).Encode();
        Assert.Equal("8204001C" + "0003E9" + "0007D0" + Addr, Convert.ToHexString(far));
        var back = Bvlc6Message.Decode(far).Value!;
        Assert.Equal((src, target, orig), (back.Source, back.Destination!.Value, back.Address!.Value));

        // Forwarded-NPDU from the factory matches the hand-built one.
        Assert.Equal("8208001B" + "0003E9" + Addr + "0120", Convert.ToHexString(Bvlc6Message.Forwarded(src, orig, new byte[] { 0x01, 0x20 }).Encode()));
    }
}
