using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Encoding;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Protocol.Tests;

public class RoundTripAndFuzzTests
{
    private static readonly ObjectIdentifier Av1 = new(ObjectType.AnalogValue, 1);
    private static readonly ObjectIdentifier Dev = new(ObjectType.Device, 389001);

    private static readonly BacnetValue[] AllValueKinds =
    [
        BacnetValue.Null, BacnetValue.Of(true), BacnetValue.Unsigned(4194303), BacnetValue.Signed(-40),
        BacnetValue.Real(-12.25f), BacnetValue.Double(1e300), new BacnetValue.OctetStringValue([1, 2, 3]),
        BacnetValue.String("Zone 4 — Temp"), new BacnetValue.BitStringValue(BacnetBitString.Parse("0100")),
        BacnetValue.Enumerated(3), new BacnetValue.DateValue(new BacnetDate(126, 12, 1, 2)),
        new BacnetValue.TimeValue(new BacnetTime(8, 0, 0, 0)), new BacnetValue.ObjectIdValue(Av1),
        new BacnetValue.ContextValue(0, [0x01]),
        new BacnetValue.ConstructedValue(2, [BacnetValue.Real(1), new BacnetValue.ConstructedValue(18, [BacnetValue.Null])]),
    ];

    [Fact]
    public void Every_value_kind_round_trips()
    {
        foreach (var v in AllValueKinds)
        {
            var w = new BacnetWriter();
            w.WriteValue(v);
            var r = new BacnetReader(w.ToArray());
            Assert.Equal(v, r.ReadAnyValue());
            Assert.True(r.EndOfData, $"leftover octets after {v}");
        }
    }

    [Fact]
    public void Every_service_round_trips()
    {
        AssertRoundTrip(new WhoIs());
        AssertRoundTrip(new WhoIs(100, 4194303));
        AssertRoundTrip(new IAm(Dev, 480, Segmentation.NoSegmentation, 7));
        AssertRoundTrip(new WhoHas(Av1, null));
        AssertRoundTrip(new WhoHas(null, BacnetCharacterString.Utf8("OAT"), 1, 10));
        AssertRoundTrip(new IHave(Dev, Av1, BacnetCharacterString.Utf8("Setpoint")));
        AssertRoundTrip(new ReadPropertyRequest(Av1, PropertyIdentifier.PriorityArray, 16));
        AssertRoundTrip(new ReadPropertyAck(Dev, PropertyIdentifier.ObjectList, null, [new BacnetValue.ObjectIdValue(Dev), new BacnetValue.ObjectIdValue(Av1)]));
        AssertRoundTrip(new WritePropertyRequest(Av1, PropertyIdentifier.PresentValue, null, [BacnetValue.Real(22)], 8));
        AssertRoundTrip(new WritePropertyRequest(Av1, PropertyIdentifier.PresentValue, null, [BacnetValue.Null], 8));
        AssertRoundTrip(new WritePropertyRequest(Av1, (PropertyIdentifier)600, 3, AllValueKinds));
        AssertRoundTrip(new ReadPropertyMultipleRequest([new ReadAccessSpecification(Dev, [new PropertyReference(PropertyIdentifier.All)])]));
        AssertRoundTrip(new WritePropertyMultipleRequest(
        [
            new WriteAccessSpecification(Av1, [new PropertyValue(PropertyIdentifier.PresentValue, null, [BacnetValue.Real(1)], 16), new PropertyValue(PropertyIdentifier.Description, null, [BacnetValue.String("x")])]),
        ]));
        AssertRoundTrip(new SubscribeCovRequest(17, Av1, true, 300));
        AssertRoundTrip(new SubscribeCovRequest(17, Av1, null, null));
        AssertRoundTrip(new CovNotification(17, Dev, Av1, 299,
        [
            new PropertyValue(PropertyIdentifier.PresentValue, null, [BacnetValue.Real(21.5f)]),
            new PropertyValue(PropertyIdentifier.StatusFlags, null, [new BacnetValue.BitStringValue(BacnetBitString.Parse("0000"))]),
        ]));
        AssertRoundTrip(new DeviceCommunicationControlRequest(5, EnableDisable.DisableInitiation, BacnetCharacterString.Utf8("filister")));
        AssertRoundTrip(new DeviceCommunicationControlRequest(null, EnableDisable.Enable, null));
        AssertRoundTrip(new ReinitializeDeviceRequest(ReinitializedState.Warmstart, null));
        AssertRoundTrip(new TimeSynchronization(new BacnetDate(126, 12, 2, 3), new BacnetTime(14, 30, 0, 0)));
        AssertRoundTrip(new BacnetError(ErrorClass.Object, ErrorCode.UnknownObject));
    }

    private static void AssertRoundTrip<T>(T service)
        where T : IBacnetService<T>
    {
        var bytes = ServiceCodec.Encode(service);
        var back = ServiceCodec.Decode<T>(bytes);
        Assert.True(back.Success, $"{typeof(T).Name}: {back.Error}");
        Assert.Equal(service, back.Value);
        Assert.Equal(Hex.Of(bytes), Hex.Of(ServiceCodec.Encode(back.Value!)));
    }

    /// <summary>Random and mutated input must never throw from the public decode entry points.</summary>
    [Fact]
    public void Decoders_never_throw_on_garbage()
    {
        var rng = new Random(20261202);
        var seeds = new List<byte[]>
        {
            Hex.Parse("01 20 FF FF 00 FF 10 08"),
            Hex.Parse("01 2C 00 05 01 0A 00 06 01 0B FE 00 05 01 0C 0C 00 00 00 05 19 55"),
            Hex.Parse("30 01 0C 0C 00 00 00 05 19 55 3E 44 42 90 99 9A 3F"),
            Hex.Parse("0E 75 01 00 04 0F AA BB"),
            ServiceCodec.Encode(new ReadPropertyMultipleAck([new ReadAccessResult(Av1, [new ReadResult(PropertyIdentifier.PresentValue, 1, AllValueKinds, null)])])),
            ServiceCodec.Encode(new CovNotification(1, Dev, Av1, 0, [new PropertyValue(PropertyIdentifier.PresentValue, null, AllValueKinds, 1)])),
        };

        for (var i = 0; i < 40_000; i++)
        {
            byte[] input;
            if (i % 2 == 0)
            {
                input = new byte[rng.Next(0, 48)];
                rng.NextBytes(input);
            }
            else
            {
                input = (byte[])seeds[rng.Next(seeds.Count)].Clone();
                var mutations = rng.Next(1, 4);
                for (var m = 0; m < mutations && input.Length > 0; m++)
                {
                    input[rng.Next(input.Length)] = (byte)rng.Next(256);
                }

                if (rng.Next(4) == 0)
                {
                    input = input[..rng.Next(input.Length + 1)];
                }
            }

            RunAllDecoders(input);
        }
    }

    private static void RunAllDecoders(byte[] input)
    {
        var npdu = Npdu.Decode(input);
        var apduSource = npdu.Success && !npdu.Value!.IsNetworkMessage ? npdu.Value.Payload : input;
        var apdu = Apdu.Decode(apduSource);
        if (apdu.Success)
        {
            _ = ServiceRegistry.Decode(apdu.Value!);
            _ = ServiceRegistry.Describe(apdu.Value!);
        }

        var tree = TagTree.Decode(input);
        foreach (var node in tree.Nodes)
        {
            _ = node.ToString();
        }

        _ = ServiceCodec.Decode<WhoIs>(input);
        _ = ServiceCodec.Decode<IAm>(input);
        _ = ServiceCodec.Decode<WhoHas>(input);
        _ = ServiceCodec.Decode<IHave>(input);
        _ = ServiceCodec.Decode<ReadPropertyRequest>(input);
        _ = ServiceCodec.Decode<ReadPropertyAck>(input);
        _ = ServiceCodec.Decode<WritePropertyRequest>(input);
        _ = ServiceCodec.Decode<ReadPropertyMultipleRequest>(input);
        _ = ServiceCodec.Decode<ReadPropertyMultipleAck>(input);
        _ = ServiceCodec.Decode<WritePropertyMultipleRequest>(input);
        _ = ServiceCodec.Decode<SubscribeCovRequest>(input);
        _ = ServiceCodec.Decode<CovNotification>(input);
        _ = ServiceCodec.Decode<DeviceCommunicationControlRequest>(input);
        _ = ServiceCodec.Decode<ReinitializeDeviceRequest>(input);
        _ = ServiceCodec.Decode<TimeSynchronization>(input);
        _ = ServiceCodec.Decode<BacnetError>(input);
    }
}
