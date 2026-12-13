using System.Diagnostics;
using System.IO.Pipes;
using BACnetToolbox.Project.Capture;

namespace BACnetToolbox.Integration.Tests;

/// <summary>Runs <c>bactb mstp …</c> and <c>bactb decode</c> as a process.</summary>
public sealed class MstpCliTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("bactb-mstp-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static async Task<(int Exit, string Out, string Err)> RunAsync(params string[] args)
    {
        var psi = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, StandardOutputEncoding = System.Text.Encoding.UTF8, StandardErrorEncoding = System.Text.Encoding.UTF8 };
        psi.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "bactb.dll"));
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        using var process = Process.Start(psi)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(60));
        return (process.ExitCode, await stdout, await stderr);
    }

    [Fact]
    public async Task Simulate_then_analyze_the_saved_capture()
    {
        var pcap = Path.Combine(_dir, "bus.pcapng");
        var raw = Path.Combine(_dir, "bus.bactbraw");
        var (exit, output, err) = await RunAsync("mstp", "simulate", "--seconds", "8", "--masters", "1,2,3", "--max-master", "3", "--duplicate", "2", "--pcap", pcap, "--raw", raw);
        Assert.True(exit == 0, err);
        Assert.Contains("Token ring: 1 → 2 → 3 → 1", output, StringComparison.Ordinal);
        Assert.Contains("share MAC 2", output, StringComparison.Ordinal);

        var (exit2, fromPcap, err2) = await RunAsync("mstp", "analyze", pcap, "--baud", "38400");
        Assert.True(exit2 == 0, err2);
        Assert.Contains("Token ring: 1 → 2 → 3 → 1", fromPcap, StringComparison.Ordinal);
        Assert.Contains("share MAC 2", fromPcap, StringComparison.Ordinal);

        // The raw log replays the same octets, so the same frames come out.
        var (exit3, fromRaw, err3) = await RunAsync("mstp", "analyze", raw, "--frames");
        Assert.True(exit3 == 0, err3);
        Assert.Equal(Line(output, "MS/TP bus report"), Line(fromRaw, "MS/TP bus report"));
        Assert.Contains("read-property-request", fromRaw, StringComparison.Ordinal);
    }

    private static string Line(string text, string prefix) => text.Split('\n').Single(l => l.StartsWith(prefix, StringComparison.Ordinal)).Trim();

    [Fact]
    public async Task Decode_an_mstp_frame_down_to_the_service()
    {
        var (exit, output, _) = await RunAsync("decode", "55 FF 05 01 03 00 0D BA 01 04 00 03 00 0C 0C 00 00 00 0D 19 55 7F 89");
        Assert.Equal(0, exit);
        Assert.Contains("MS/TP Data-Expecting-Reply 3→1", output, StringComparison.Ordinal);
        Assert.Contains("CRCs OK", output, StringComparison.Ordinal);
        Assert.Contains("read-property-request", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Decode_reports_a_bad_header_crc_with_the_right_value()
    {
        var (exit, output, _) = await RunAsync("decode", "55FF000201000000");
        Assert.Equal(1, exit);
        Assert.Contains("BadHeaderCrc", output, StringComparison.Ordinal);
        Assert.Contains("expected header CRC 73", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Analyze_missing_file_is_a_usage_error()
    {
        var (exit, _, err) = await RunAsync("mstp", "analyze", Path.Combine(_dir, "nope.pcapng"));
        Assert.Equal(3, exit);
        Assert.Contains("does not exist", err, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Analyze_a_file_that_is_not_a_capture_is_a_usage_error()
    {
        var path = Path.Combine(_dir, "notes.txt");
        await File.WriteAllTextAsync(path, "hello world, not a capture");
        var (exit, _, err) = await RunAsync("mstp", "analyze", path);
        Assert.Equal(3, exit);
        Assert.Contains("Not a pcap or pcapng file", err, StringComparison.Ordinal);
        Assert.DoesNotContain("Unhandled", err, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Capture_from_the_simulated_bus_runs_in_real_time()
    {
        var sw = Stopwatch.StartNew();
        var (exit, output, err) = await RunAsync("mstp", "capture", "sim", "--duration", "2");
        Assert.True(exit == 0, err);
        Assert.InRange(sw.Elapsed.TotalSeconds, 1.9, 30);
        Assert.Contains("simulated MS/TP bus @ 38400", err, StringComparison.Ordinal);
        Assert.Contains("Token ring: 1 → 2 → 3 → 5 → 1", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Extcap_lists_interfaces_link_type_and_options()
    {
        var (exit, list, _) = await RunAsync("extcap", "--extcap-interfaces", "--extcap-version=4.6");
        Assert.Equal(0, exit);
        Assert.StartsWith("extcap {version=", list, StringComparison.Ordinal);
        Assert.Contains("interface {value=bactb-mstp-sim}{display=BACnet MS/TP simulated bus (BACnet Tool Box)}", list, StringComparison.Ordinal);

        var (exit2, dlts, _) = await RunAsync("extcap", "--extcap-dlts", "--extcap-interface", "bactb-mstp-COM1");
        Assert.Equal(0, exit2);
        Assert.Contains("dlt {number=165}", dlts, StringComparison.Ordinal);

        var (exit3, config, _) = await RunAsync("extcap", "--extcap-config", "--extcap-interface", "bactb-mstp-COM1", "--some-future-wireshark-option");
        Assert.Equal(0, exit3);
        Assert.Contains("{call=--baud}", config, StringComparison.Ordinal);
        Assert.Contains("{value=auto}{display=Auto-detect}{default=true}", config, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Extcap_captures_into_wiresharks_fifo_and_stops_when_it_closes()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var name = $"bactb-test-{Guid.NewGuid():N}";
        var received = new MemoryStream();
        Task<(int Exit, string Out, string Err)> run;
        await using (var fifo = new NamedPipeServerStream(name, PipeDirection.In, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous))
        {
            run = RunAsync("extcap", "--capture", "--extcap-interface", "bactb-mstp-sim", "--fifo", $@"\\.\pipe\{name}", "--masters", "4,7");
            await fifo.WaitForConnectionAsync().WaitAsync(TimeSpan.FromSeconds(30));
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            try
            {
                await fifo.CopyToAsync(received, cts.Token);
            }
            catch (OperationCanceledException)
            {
            }
        }

        // Wireshark closing its end is a normal stop.
        var (exit, _, err) = await run;
        Assert.True(exit == 0, err);

        received.Position = 0;
        var packets = new List<CapturedPacket>();
        using var reader = CaptureReader.Read(received).GetEnumerator();
        try
        {
            while (reader.MoveNext())
            {
                packets.Add(reader.Current);
            }
        }
        catch (EndOfStreamException)
        {
            // The last block may be cut off where the copy stopped.
        }

        Assert.True(packets.Count > 50, $"{packets.Count} packets");
        Assert.All(packets, p => Assert.Equal(LinkTypes.BacnetMsTp, p.LinkType));
        Assert.Contains(packets, p => p.Data is [0x55, 0xFF, 0x00, 0x07, 0x04, ..]); // Token 4 → 7
    }

    [Fact]
    public async Task Extcap_install_writes_a_launcher_that_runs_this_bactb()
    {
        var (exit, output, err) = await RunAsync("mstp", "extcap-install", "--dir", _dir);
        Assert.True(exit == 0, err);
        var launcher = Directory.GetFiles(_dir, "bactb-mstp*").Single();
        var text = await File.ReadAllTextAsync(launcher);
        Assert.Contains("extcap", text, StringComparison.Ordinal);
        Assert.Contains("bactb.dll", text, StringComparison.Ordinal); // run here through dotnet + dll
        Assert.Contains("Installed", output, StringComparison.Ordinal);

        var (exit2, _, _) = await RunAsync("mstp", "extcap-install", "--dir", _dir, "--uninstall");
        Assert.Equal(0, exit2);
        Assert.Empty(Directory.GetFiles(_dir, "bactb-mstp*"));
    }
}
