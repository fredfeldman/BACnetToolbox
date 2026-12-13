using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Integration.Tests;

public sealed class LogRecordRepairTests
{
    // ReadRange-ACK service data from YABE's DemoServer (trend-log,0, three unsigned records):
    // the log-datum is "41 0F" (application tag 4) where BACnet requires context [4] "49 0F".
    private const string YabeAck =
        "0C05000000 1983 3A05A0 4903 5E" +
        " 0E A47E0C0506 B4041C1030 0F 1E 410F 1F" +
        " 0E A47E0C0506 B4041C1130 0F 1E 4142 1F" +
        " 0E A47E0C0506 B4041C1230 0F 1E 4125 1F 5F";

    private static byte[] Bytes(string hex) => Convert.FromHexString(hex.Replace(" ", "", StringComparison.Ordinal));

    [Fact]
    public void Yabe_log_records_decode_after_repair()
    {
        var data = Bytes(YabeAck);
        var strict = ServiceCodec.Decode<ReadRangeAck>(data);
        Assert.False(strict.Success);

        var repaired = LogRecordRepair.RepairReadRangeAck(data);
        Assert.NotNull(repaired);
        var ack = ServiceCodec.Decode<ReadRangeAck>(repaired).ValueOrThrow();
        Assert.Equal(3u, ack.ItemCount);
        var log = PropertyDatatypes.Decode(PropertyIdentifier.LogBuffer, null, ack.ItemData, ObjectType.TrendLog);
        Assert.True(log.Success, log.Error?.ToString());
        var records = log.Value!.Items.Cast<LogRecord>().ToList();
        Assert.Equal([15.0, 66.0, 37.0], records.Select(r => (double)((BacnetValue.UnsignedValue)r.Value!).Value));
        Assert.Equal(new DateOnly(2026, 12, 5), records[0].Timestamp.Date.ToDate());
    }

    [Fact]
    public void Yabe_status_flags_and_boolean_datum_are_repaired()
    {
        // Boolean datum "11 01" (application tag 1 with a content octet) and status as [2]{application BIT STRING}.
        var data = Bytes("0C05000000 1983 3A05E0 4901 5E 0E A47E0C0506 B4041C1030 0F 1E 1101 1F 2E 820400 2F 5F");
        var ack = ServiceCodec.Decode<ReadRangeAck>(LogRecordRepair.RepairReadRangeAck(data)!).ValueOrThrow();
        var record = Assert.Single(PropertyDatatypes.Decode(PropertyIdentifier.LogBuffer, null, ack.ItemData, ObjectType.TrendLog).Value!.Items.Cast<LogRecord>());
        Assert.Equal(BacnetValue.Of(true), record.Value);
        Assert.NotNull(record.StatusFlags);
    }

    [Fact]
    public void Well_formed_ack_is_left_alone()
    {
        var good = Bytes("0C05000000 1983 3A05E0 4901 5E 0E A47E0C0506 B4041C1030 0F 1E 490F 1F 2A0400 5F");
        Assert.True(ServiceCodec.Decode<ReadRangeAck>(good).Success);
        Assert.Equal(good, LogRecordRepair.RepairReadRangeAck(good));
    }
}
