using System.Buffers.Binary;
using System.Diagnostics;
using System.Threading.Channels;

namespace BACnetToolbox.Transport.Virtual;

/// <summary>
/// An in-memory LAN segment for emulated sites: every attached port gets a 2-octet MAC, unicasts go to one
/// port, broadcasts to all others. Each port delivers on its own task, in order, so a device can answer from
/// inside its receive handler. Thousands of frames a second, no sockets.
/// </summary>
public sealed class VirtualLan
{
    private readonly Lock _gate = new();
    private readonly Dictionary<ushort, VirtualLanPort> _ports = [];
    private long _frames;

    public VirtualLan(string name, int maxNpduLength = 1497)
    {
        Name = name;
        MaxNpduLength = maxNpduLength;
    }

    public string Name { get; }

    public int MaxNpduLength { get; }

    public long Frames => Interlocked.Read(ref _frames);

    public int PortCount
    {
        get
        {
            lock (_gate)
            {
                return _ports.Count;
            }
        }
    }

    /// <summary>Attach a port with MAC <paramref name="mac"/> (null: the next free one from 1).</summary>
    public VirtualLanPort Attach(ushort? mac = null)
    {
        lock (_gate)
        {
            var m = mac ?? (ushort)Enumerable.Range(1, ushort.MaxValue - 1).First(i => !_ports.ContainsKey((ushort)i));
            if (_ports.ContainsKey(m))
            {
                throw new ArgumentException($"MAC {m} is already on {Name}.", nameof(mac));
            }

            var port = new VirtualLanPort(this, m);
            _ports[m] = port;
            return port;
        }
    }

    internal void Detach(VirtualLanPort port)
    {
        lock (_gate)
        {
            _ports.Remove(port.Mac);
        }
    }

    internal void Send(VirtualLanPort from, byte[]? destination, ReadOnlyMemory<byte> npdu)
    {
        var copy = npdu.ToArray();
        var ts = Stopwatch.GetTimestamp();
        var broadcast = destination is not { Length: 2 } || destination is [0xFF, 0xFF];
        VirtualLanPort[] targets;
        lock (_gate)
        {
            targets = broadcast ? [.. _ports.Values.Where(p => p != from)]
                : _ports.TryGetValue(BinaryPrimitives.ReadUInt16BigEndian(destination), out var one) && one != from ? [one] : [];
        }
        foreach (var t in targets)
        {
            Interlocked.Increment(ref _frames);
            t.Post(new DatalinkFrame(from.LocalMac, copy, 0, broadcast, ts));
        }
    }
}

/// <summary>One port on a <see cref="VirtualLan"/>.</summary>
public sealed class VirtualLanPort : IDatalinkPort
{
    private readonly VirtualLan _lan;
    private readonly Channel<DatalinkFrame> _inbox = Channel.CreateUnbounded<DatalinkFrame>(new UnboundedChannelOptions { SingleReader = true });
    private readonly Task _pump;

    internal VirtualLanPort(VirtualLan lan, ushort mac)
    {
        _lan = lan;
        Mac = mac;
        LocalMac = [(byte)(mac >> 8), (byte)mac];
        _pump = Task.Run(PumpAsync);
    }

    public ushort Mac { get; }

    public string Name => $"{_lan.Name} MAC {Mac}";

    public byte[] LocalMac { get; }

    public int MaxNpduLength => _lan.MaxNpduLength;

    public event Action<DatalinkFrame>? FrameReceived;

    public ValueTask SendAsync(byte[]? destinationMac, ReadOnlyMemory<byte> npdu, CancellationToken cancellationToken = default)
    {
        if (npdu.Length > MaxNpduLength)
        {
            throw new ArgumentException($"NPDU of {npdu.Length} octets is longer than {Name} carries ({MaxNpduLength}).", nameof(npdu));
        }

        _lan.Send(this, destinationMac, npdu);
        return ValueTask.CompletedTask;
    }

    internal void Post(DatalinkFrame frame) => _inbox.Writer.TryWrite(frame);

    private async Task PumpAsync()
    {
        await foreach (var frame in _inbox.Reader.ReadAllAsync().ConfigureAwait(false))
        {
            try
            {
                FrameReceived?.Invoke(frame);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // A handler failing must not stop the port.
                Debug.WriteLine($"{Name}: {ex.Message}");
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        _lan.Detach(this);
        _inbox.Writer.TryComplete();
        await _pump.ConfigureAwait(false);
    }
}
