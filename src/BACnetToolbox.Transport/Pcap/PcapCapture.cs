using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

namespace BACnetToolbox.Transport.Pcap;

/// <summary>A capture device of Npcap / libpcap.</summary>
public sealed record PcapDevice(string Name, string? Description, IReadOnlyList<IPAddress> Addresses, bool Loopback, bool Up)
{
    public override string ToString() => $"{Name}" + (Description is null ? "" : $" ({Description})") + (Addresses.Count == 0 ? "" : $" {string.Join(", ", Addresses)}");
}

/// <summary>One captured frame: time, link type (DLT), the octets captured and the length on the wire.</summary>
public sealed record PcapFrame(DateTime TimestampUtc, ushort LinkType, byte[] Data, int WireLength);

/// <summary>
/// Passive capture through Npcap (Windows) or libpcap (Linux), called directly (no wrapper package). Npcap is a
/// separate install under its own license and is not shipped with this tool. Sees traffic not addressed to
/// this PC only on a span port, hub or TAP.
/// </summary>
public sealed class PcapCapture : IAsyncDisposable
{
    private const string Lib = "wpcap";
    private const int ErrorBufferSize = 256;
    private const int PromiscuousFlag = 1;
    private const uint LoopbackFlag = 0x1;
    private const uint UpFlag = 0x2;

    private static readonly Lazy<string?> Load = new(TryLoad);

    private readonly IntPtr _handle;
    private readonly Thread _thread;
    private volatile bool _stop;

    private PcapCapture(IntPtr handle, PcapDevice device, string filter)
    {
        _handle = handle;
        Device = device;
        Filter = filter;
        LinkType = (ushort)pcap_datalink(handle);
        _thread = new Thread(ReadLoop) { IsBackground = true, Name = "pcap " + device.Name };
    }

    public PcapDevice Device { get; }

    public string Filter { get; }

    public ushort LinkType { get; }

    public long Frames { get; private set; }

    /// <summary>A frame arrived (on the capture thread).</summary>
    public event Action<PcapFrame>? FrameReceived;

    /// <summary>The capture stopped with an error.</summary>
    public event Action<string>? Failed;

    /// <summary>Npcap/libpcap version text, or null with <paramref name="why"/> if it cannot be loaded.</summary>
    public static string? Version(out string? why)
    {
        why = Load.Value;
        if (why is not null)
        {
            return null;
        }

        return Marshal.PtrToStringAnsi(pcap_lib_version());
    }

    public static bool IsAvailable => Load.Value is null;

    /// <summary>Capture devices with their IPv4 addresses.</summary>
    public static IReadOnlyList<PcapDevice> Devices()
    {
        Require();
        var err = new byte[ErrorBufferSize];
        if (pcap_findalldevs(out var list, err) != 0)
        {
            throw new InvalidOperationException("Npcap/libpcap could not list devices: " + Text(err));
        }

        var result = new List<PcapDevice>();
        try
        {
            for (var p = list; p != IntPtr.Zero; p = Marshal.ReadIntPtr(p))
            {
                var name = Marshal.PtrToStringAnsi(Marshal.ReadIntPtr(p, IntPtr.Size)) ?? "";
                var description = Marshal.PtrToStringAnsi(Marshal.ReadIntPtr(p, 2 * IntPtr.Size));
                var flags = (uint)Marshal.ReadInt32(p, 4 * IntPtr.Size);
                var addresses = new List<IPAddress>();
                for (var a = Marshal.ReadIntPtr(p, 3 * IntPtr.Size); a != IntPtr.Zero; a = Marshal.ReadIntPtr(a))
                {
                    if (ReadIpv4(Marshal.ReadIntPtr(a, IntPtr.Size)) is { } ip)
                    {
                        addresses.Add(ip);
                    }
                }

                result.Add(new PcapDevice(name, description, addresses, (flags & LoopbackFlag) != 0, (flags & UpFlag) != 0));
            }
        }
        finally
        {
            pcap_freealldevs(list);
        }

        return result;
    }

    /// <summary>
    /// Find a device by name, description text or one of its IPv4 addresses ("192.168.1.10"). Null: the first
    /// device that is up and has an IPv4 address.
    /// </summary>
    public static PcapDevice Find(string? what)
    {
        var devices = Devices();
        if (what is null)
        {
            // The adapter with the default gateway (the one B/IP uses), else the first one up with an address.
            var routed = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up && n.GetIPProperties().GatewayAddresses.Any(g => g.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork))
                .SelectMany(n => n.GetIPProperties().UnicastAddresses.Select(u => u.Address))
                .ToHashSet();
            return devices.FirstOrDefault(d => d.Up && d.Addresses.Any(routed.Contains))
                ?? devices.FirstOrDefault(d => d.Up && !d.Loopback && d.Addresses.Count > 0)
                ?? throw new InvalidOperationException("No capture device with an IPv4 address is up.");
        }

        return devices.FirstOrDefault(d => d.Name.Equals(what, StringComparison.OrdinalIgnoreCase))
            ?? devices.FirstOrDefault(d => IPAddress.TryParse(what, out var ip) && d.Addresses.Contains(ip))
            ?? devices.FirstOrDefault(d => d.Description?.Contains(what, StringComparison.OrdinalIgnoreCase) == true)
            ?? throw new InvalidOperationException($"No capture device matches '{what}'. Devices: {string.Join("; ", devices)}");
    }

    /// <summary>Open <paramref name="device"/> (promiscuous) with a BPF <paramref name="filter"/> and start reading.</summary>
    public static PcapCapture Start(PcapDevice device, string filter = "udp", bool promiscuous = true)
    {
        Require();
        var err = new byte[ErrorBufferSize];
        var handle = pcap_open_live(device.Name, 65535, promiscuous ? PromiscuousFlag : 0, 100, err);
        if (handle == IntPtr.Zero)
        {
            throw new InvalidOperationException($"Could not open {device.Name}: {Text(err)}");
        }

        try
        {
            if (pcap_compile(handle, out var program, filter, 1, 0xFFFFFFFF) != 0)
            {
                throw new FormatException($"Capture filter '{filter}': {Marshal.PtrToStringAnsi(pcap_geterr(handle))}");
            }

            try
            {
                if (pcap_setfilter(handle, ref program) != 0)
                {
                    throw new InvalidOperationException($"Capture filter '{filter}': {Marshal.PtrToStringAnsi(pcap_geterr(handle))}");
                }
            }
            finally
            {
                pcap_freecode(ref program);
            }
        }
        catch
        {
            pcap_close(handle);
            throw;
        }

        var capture = new PcapCapture(handle, device, filter);
        capture._thread.Start();
        return capture;
    }

    /// <summary>Packets the kernel/driver received and dropped (buffer full), as pcap counts them.</summary>
    public (uint Received, uint Dropped) Statistics()
    {
        var stats = new PcapStat();
        return pcap_stats(_handle, ref stats) == 0 ? (stats.Received, stats.Dropped) : (0, 0);
    }

    private void ReadLoop()
    {
        while (!_stop)
        {
            var r = pcap_next_ex(_handle, out var header, out var data);
            if (r == 0)
            {
                continue; // read timeout
            }

            if (r < 0)
            {
                if (!_stop)
                {
                    Failed?.Invoke(r == -2 ? "stopped" : Marshal.PtrToStringAnsi(pcap_geterr(_handle)) ?? "capture error");
                }

                return;
            }

            var (time, caplen, len) = ReadHeader(header);
            var bytes = new byte[caplen];
            Marshal.Copy(data, bytes, 0, (int)caplen);
            Frames++;
            try
            {
                FrameReceived?.Invoke(new PcapFrame(time, LinkType, bytes, (int)len));
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                Failed?.Invoke("handler failed: " + ex.Message);
            }
        }
    }

    /// <summary>pcap_pkthdr: struct timeval (two C longs: 32-bit on Windows, 64-bit on 64-bit Linux), caplen, len.</summary>
    private static (DateTime Time, uint CapLen, uint Len) ReadHeader(IntPtr h)
    {
        var longSize = OperatingSystem.IsWindows() ? 4 : IntPtr.Size;
        long sec = longSize == 4 ? Marshal.ReadInt32(h) : Marshal.ReadInt64(h);
        long usec = longSize == 4 ? Marshal.ReadInt32(h, 4) : Marshal.ReadInt64(h, 8);
        var caplen = (uint)Marshal.ReadInt32(h, 2 * longSize);
        var len = (uint)Marshal.ReadInt32(h, (2 * longSize) + 4);
        return (DateTime.UnixEpoch.AddSeconds(sec).AddTicks(usec * 10), caplen, len);
    }

    private static IPAddress? ReadIpv4(IntPtr sockaddr)
    {
        if (sockaddr == IntPtr.Zero)
        {
            return null;
        }

        // sockaddr_in: family (16 bits; on BSD/macOS a length octet and a family octet), port, address.
        var family = OperatingSystem.IsWindows() || OperatingSystem.IsLinux() ? Marshal.ReadInt16(sockaddr) : Marshal.ReadByte(sockaddr, 1);
        if (family != 2)
        {
            return null;
        }

        var b = new byte[4];
        Marshal.Copy(sockaddr + 4, b, 0, 4);
        return new IPAddress(b);
    }

    public async ValueTask DisposeAsync()
    {
        _stop = true;
        pcap_breakloop(_handle);
        await Task.Run(() => _thread.Join(TimeSpan.FromSeconds(2))).ConfigureAwait(false);
        pcap_close(_handle);
    }

    private static string Text(byte[] buffer) => Encoding.ASCII.GetString(buffer, 0, Math.Max(0, Array.IndexOf(buffer, (byte)0) is var n && n >= 0 ? n : buffer.Length));

    private static void Require()
    {
        if (Load.Value is { } why)
        {
            throw new InvalidOperationException(why);
        }
    }

    /// <summary>Point the loader at Npcap's folder (System32\Npcap) or the Linux libpcap names.</summary>
    private static string? TryLoad()
    {
        NativeLibrary.SetDllImportResolver(typeof(PcapCapture).Assembly, Resolve);
        try
        {
            _ = pcap_lib_version();
            return null;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            return OperatingSystem.IsWindows()
                ? "Npcap is not installed (https://npcap.com). Install it to capture traffic not addressed to this PC."
                : "libpcap is not installed (e.g. apt install libpcap0.8).";
        }
    }

    private static IntPtr Resolve(string name, Assembly assembly, DllImportSearchPath? path)
    {
        if (name != Lib)
        {
            return IntPtr.Zero;
        }

        IEnumerable<string> candidates = OperatingSystem.IsWindows()
            ? [Path.Combine(Environment.SystemDirectory, "Npcap", "wpcap.dll"), "wpcap.dll"]
            : ["libpcap.so.1", "libpcap.so.0.8", "libpcap.so", "libpcap.dylib"];
        foreach (var c in candidates)
        {
            if (NativeLibrary.TryLoad(c, out var handle))
            {
                return handle;
            }
        }

        return IntPtr.Zero;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BpfProgram
    {
        public uint Length;
        public IntPtr Instructions;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PcapStat
    {
        public uint Received;
        public uint Dropped;
        public uint InterfaceDropped;
    }

#pragma warning disable SYSLIB1054 // LibraryImport needs unsafe code; these few calls are fine with DllImport.
#pragma warning disable CA2101 // ANSI strings are what libpcap takes.
    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr pcap_lib_version();

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi, BestFitMapping = false)]
    private static extern int pcap_findalldevs(out IntPtr devices, byte[] errbuf);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    private static extern void pcap_freealldevs(IntPtr devices);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi, BestFitMapping = false)]
    private static extern IntPtr pcap_open_live(string device, int snaplen, int promisc, int timeoutMs, byte[] errbuf);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    private static extern int pcap_datalink(IntPtr handle);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi, BestFitMapping = false)]
    private static extern int pcap_compile(IntPtr handle, out BpfProgram program, string filter, int optimize, uint netmask);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    private static extern int pcap_setfilter(IntPtr handle, ref BpfProgram program);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    private static extern void pcap_freecode(ref BpfProgram program);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    private static extern int pcap_next_ex(IntPtr handle, out IntPtr header, out IntPtr data);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    private static extern void pcap_breakloop(IntPtr handle);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    private static extern void pcap_close(IntPtr handle);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr pcap_geterr(IntPtr handle);

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    private static extern int pcap_stats(IntPtr handle, ref PcapStat stats);
#pragma warning restore CA2101
#pragma warning restore SYSLIB1054
}
