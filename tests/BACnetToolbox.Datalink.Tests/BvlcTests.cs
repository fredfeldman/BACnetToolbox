using BACnetToolbox.Datalink.Bip;

namespace BACnetToolbox.Datalink.Tests;

public class BvlcTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s.Replace(" ", "", StringComparison.Ordinal));

    [Fact]
    public void Original_broadcast_who_is()
    {
        var bytes = Hex("81 0B 00 0C 01 20 FF FF 00 FF 10 08");
        var msg = BvlcMessage.Decode(bytes).ValueOrThrow();
        Assert.Equal(BvlcFunction.OriginalBroadcastNpdu, msg.Function);
        Assert.Equal(4, msg.NpduOffset);
        Assert.Equal("0120FFFF00FF1008", Convert.ToHexString(msg.Npdu.Span));
        Assert.Equal(bytes, BvlcMessage.Broadcast(msg.Npdu).Encode());
    }

    [Fact]
    public void Forwarded_npdu_keeps_original_source()
    {
        var bytes = Hex("81 04 00 10 C0 A8 01 0A BA C0 01 00 10 08 AA BB");
        var msg = BvlcMessage.Decode(bytes).ValueOrThrow();
        Assert.Equal(BipAddress.Parse("192.168.1.10:47808"), msg.Address);
        Assert.Equal(10, msg.NpduOffset);
        Assert.Equal(bytes, msg.Encode());
    }

    [Fact]
    public void Register_foreign_device_and_result()
    {
        Assert.Equal(Hex("81 05 00 06 01 2C"), BvlcMessage.RegisterForeignDevice(300).Encode());
        Assert.Equal(Hex("81 00 00 06 00 30"), BvlcMessage.Result(BvlcResultCode.RegisterForeignDeviceNak).Encode());
        Assert.Equal(BvlcResultCode.Successful, BvlcMessage.Decode(Hex("81 00 00 06 00 00")).ValueOrThrow().ResultCode);
    }

    [Fact]
    public void Bdt_and_fdt_tables_round_trip()
    {
        var bdt = new BvlcMessage(BvlcFunction.ReadBroadcastDistributionTableAck)
        {
            BroadcastDistributionTable = [new BdtEntry(BipAddress.Parse("192.168.1.1"), 0xFFFFFFFF), new BdtEntry(BipAddress.Parse("10.0.0.1:47809"), 0xFFFFFF00)],
        };
        var back = BvlcMessage.Decode(bdt.Encode()).ValueOrThrow();
        Assert.Equal(bdt.BroadcastDistributionTable, back.BroadcastDistributionTable);
        Assert.Equal("192.168.1.1:47808 mask 255.255.255.255", back.BroadcastDistributionTable![0].ToString());
        Assert.Equal("10.0.0.1:47809 mask 255.255.255.0", back.BroadcastDistributionTable![1].ToString());

        var fdt = new BvlcMessage(BvlcFunction.ReadForeignDeviceTableAck) { ForeignDeviceTable = [new FdtEntry(BipAddress.Parse("172.16.0.9:47808"), 300, 312)] };
        Assert.Equal(fdt.ForeignDeviceTable, BvlcMessage.Decode(fdt.Encode()).ValueOrThrow().ForeignDeviceTable);
    }

    [Theory]
    [InlineData("81 0A", 0, "needs 4 octets")]
    [InlineData("82 0A 00 04", 0, "BACnet/IPv6")]
    [InlineData("81 0A 00 09 01 00", 2, "length 9")]
    [InlineData("81 00 00 05 00", 4, "must be 2 octets")]
    [InlineData("81 04 00 07 C0 A8 01", 4, "6-octet original source")]
    [InlineData("81 03 00 09 C0 A8 01 01 BA", 4, "not a multiple of 10")]
    [InlineData("81 0F 00 04", 1, "unknown BVLC function 0x0F")]
    public void Malformed_frames_report_offset(string hex, int offset, string reason)
    {
        var r = BvlcMessage.Decode(Hex(hex), baseOffset: 42);
        Assert.False(r.Success);
        Assert.Equal(42 + offset, r.Error!.Offset);
        Assert.Contains(reason, r.Error.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Garbage_never_throws()
    {
        var rng = new Random(7);
        for (var i = 0; i < 20_000; i++)
        {
            var data = new byte[rng.Next(0, 40)];
            rng.NextBytes(data);
            if (data.Length >= 4 && rng.Next(2) == 0)
            {
                data[0] = 0x81;
                data[1] = (byte)rng.Next(0, 14);
                data[2] = 0;
                data[3] = (byte)data.Length;
            }

            _ = BvlcMessage.Decode(data);
        }
    }

    [Fact]
    public void Address_parsing_and_mac()
    {
        var a = BipAddress.Parse("192.168.1.10");
        Assert.Equal(47808, a.Port);
        Assert.Equal(Hex("C0 A8 01 0A BA C0"), a.ToMac());
        Assert.Equal(a, BipAddress.FromMac(a.ToMac()));
        Assert.Equal("192.168.1.10:47809", BipAddress.Parse("192.168.1.10:47809").ToString());
    }
}
