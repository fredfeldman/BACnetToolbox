using System.Buffers.Binary;
using System.Globalization;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Engine.Simulator;

/// <summary>B/IP faults: broken BVLL on the frames a simulated device sends, and NAKs to BBMD requests.</summary>
public sealed record BipFaults
{
    /// <summary>Put a wrong length in the BVLC header of every Nth frame (0: never).</summary>
    public int BadLengthEvery { get; init; }

    /// <summary>Send every Nth unicast as a Forwarded-NPDU whose originating address is <see cref="BadOrigin"/> (0: never).</summary>
    public int ForwardedBadOriginEvery { get; init; }

    /// <summary>The bogus originating address used by <see cref="ForwardedBadOriginEvery"/>.</summary>
    public BipAddress BadOrigin { get; init; } = new(0, 0);

    /// <summary>Answer every BBMD request (Register-Foreign-Device, Read/Write-BDT, Read-FDT, Delete-FDT-Entry) with its NAK.</summary>
    public bool NakBbmdRequests { get; init; }

    public bool Any => BadLengthEvery > 0 || ForwardedBadOriginEvery > 0 || NakBbmdRequests;

    /// <summary>Parse words like <c>bad-length=5</c>, <c>forwarded-bad-origin=3</c>, <c>nak</c>.</summary>
    public static BipFaults Parse(IEnumerable<string> words)
    {
        var f = new BipFaults();
        foreach (var word in words.SelectMany(w => w.Split([' ', ','], StringSplitOptions.RemoveEmptyEntries)))
        {
            var eq = word.IndexOf('=', StringComparison.Ordinal);
            var key = (eq < 0 ? word : word[..eq]).ToLowerInvariant();
            var value = eq < 0 ? "1" : word[(eq + 1)..];
            f = key switch
            {
                "bad-length" => f with { BadLengthEvery = int.Parse(value, CultureInfo.InvariantCulture) },
                "forwarded-bad-origin" => f with { ForwardedBadOriginEvery = int.Parse(value, CultureInfo.InvariantCulture) },
                "nak" => f with { NakBbmdRequests = true },
                _ => throw new FormatException($"Unknown B/IP fault '{word}'. Use bad-length=N, forwarded-bad-origin=N, nak."),
            };
        }

        return f;
    }

    public override string ToString()
    {
        var parts = new List<string>();
        if (BadLengthEvery > 0)
        {
            parts.Add(string.Create(CultureInfo.InvariantCulture, $"bad-length={BadLengthEvery}"));
        }

        if (ForwardedBadOriginEvery > 0)
        {
            parts.Add(string.Create(CultureInfo.InvariantCulture, $"forwarded-bad-origin={ForwardedBadOriginEvery}"));
        }

        if (NakBbmdRequests)
        {
            parts.Add("nak");
        }

        return parts.Count == 0 ? "none" : string.Join(' ', parts);
    }
}

/// <summary>A <see cref="BipPort"/> that commits the faults in <see cref="Faults"/> on the way out.</summary>
public sealed class FaultyBipPort : IDatalinkPort
{
    private readonly BipPort _inner;
    private int _sent;
    private int _unicasts;

    public FaultyBipPort(BipPort inner, BipFaults faults)
    {
        _inner = inner;
        Faults = faults;
        inner.BvlcReceived += OnBvlc;
    }

    public BipPort Inner => _inner;

    public BipFaults Faults { get; set; }

    public long FramesCorrupted { get; private set; }

    public string Name => _inner.Name;

    public byte[] LocalMac => _inner.LocalMac;

    public int MaxNpduLength => _inner.MaxNpduLength;

    public event Action<DatalinkFrame>? FrameReceived
    {
        add => _inner.FrameReceived += value;
        remove => _inner.FrameReceived -= value;
    }

    public ValueTask SendAsync(byte[]? destinationMac, ReadOnlyMemory<byte> npdu, CancellationToken cancellationToken = default)
    {
        var f = Faults;
        var n = Interlocked.Increment(ref _sent);
        var to = destinationMac is null ? _inner.BroadcastEndPoint : BipAddress.FromMac(destinationMac).ToEndPoint();
        if (destinationMac is not null && f.ForwardedBadOriginEvery > 0 && Interlocked.Increment(ref _unicasts) % f.ForwardedBadOriginEvery == 0)
        {
            FramesCorrupted++;
            return _inner.SendBvlcAsync(to, BvlcMessage.Forwarded(f.BadOrigin, npdu), cancellationToken);
        }

        if (f.BadLengthEvery > 0 && n % f.BadLengthEvery == 0)
        {
            var message = destinationMac is null ? BvlcMessage.Broadcast(npdu) : BvlcMessage.Unicast(npdu);
            var bytes = message.Encode();
            BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(2), (ushort)(bytes.Length + 7));
            FramesCorrupted++;
            return _inner.SendRawAsync(to, bytes, cancellationToken);
        }

        return _inner.SendAsync(destinationMac, npdu, cancellationToken);
    }

    private void OnBvlc(BvlcReceived e)
    {
        if (!Faults.NakBbmdRequests)
        {
            return;
        }

        BvlcResultCode? nak = e.Message.Function switch
        {
            BvlcFunction.RegisterForeignDevice => BvlcResultCode.RegisterForeignDeviceNak,
            BvlcFunction.ReadBroadcastDistributionTable => BvlcResultCode.ReadBroadcastDistributionTableNak,
            BvlcFunction.WriteBroadcastDistributionTable => BvlcResultCode.WriteBroadcastDistributionTableNak,
            BvlcFunction.ReadForeignDeviceTable => BvlcResultCode.ReadForeignDeviceTableNak,
            BvlcFunction.DeleteForeignDeviceTableEntry => BvlcResultCode.DeleteForeignDeviceTableEntryNak,
            _ => null,
        };
        if (nak is { } code)
        {
            _ = _inner.SendBvlcAsync(e.From, BvlcMessage.Result(code)).AsTask();
        }
    }

    public ValueTask DisposeAsync()
    {
        _inner.BvlcReceived -= OnBvlc;
        return _inner.DisposeAsync();
    }
}
