using System.Diagnostics;
using System.Net;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Protocol;

namespace BACnetToolbox.Integration.Tests;

/// <summary>Runs the real bactb executable against a loopback device.</summary>
public sealed class CliEndToEndTests : IAsyncLifetime
{
    private int _clientPort;
    private LoopbackDevice _device = null!;

    public async Task InitializeAsync()
    {
        _clientPort = LoopbackDevice.FreePort();
        _device = await LoopbackDevice.StartAsync(LoopbackDevice.FreePort(), new IPEndPoint(IPAddress.Loopback, _clientPort), objectCount: 120, options: new ServerOptions { MaxApduAccepted = 480 });
    }

    public async Task DisposeAsync() => await _device.DisposeAsync();

    private async Task<(int Exit, string Out, string Err)> RunAsync(params string[] args)
    {
        var psi = new ProcessStartInfo("dotnet")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        psi.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "bactb.dll"));
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        foreach (var a in new[] { "--interface", "127.0.0.1", "--port", _clientPort.ToString(System.Globalization.CultureInfo.InvariantCulture), "--exclusive", "--timeout", "500", "--retries", "1" })
        {
            psi.ArgumentList.Add(a);
        }

        using var process = Process.Start(psi)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30));
        return (process.ExitCode, await stdout, await stderr);
    }

    private string Addr => _device.Port.LocalAddress.ToString();

    [Fact]
    public async Task Read_present_value()
    {
        var (exit, output, err) = await RunAsync("read", "1001", "av:3", "pv", "--address", Addr);
        Assert.True(exit == 0, err);
        Assert.Equal("3", output.Trim());
    }

    [Fact]
    public async Task Read_segmented_object_list()
    {
        var (exit, output, err) = await RunAsync("read", "1001", "device:1001", "object-list", "--address", Addr);
        Assert.True(exit == 0, err);
        var lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(123, lines.Length); // device, 120 analog values, a schedule and a trend log
        Assert.Equal("[121] (analog-value,120)", lines[120].Trim());
    }

    [Fact]
    public async Task Write_then_read_back()
    {
        var (exit, output, err) = await RunAsync("write", "1001", "analog-value:2", "present-value", "55.5", "--priority", "8", "--address", Addr);
        Assert.True(exit == 0, err);
        Assert.Contains("OK", output, StringComparison.Ordinal);
        Assert.Equal([BacnetValue.Real(55.5f)], _device.Get(new ObjectIdentifier(ObjectType.AnalogValue, 2), PropertyIdentifier.PresentValue));
    }

    [Fact]
    public async Task Device_error_exits_1()
    {
        var (exit, _, err) = await RunAsync("read", "1001", "av:1", "reliability", "--address", Addr);
        Assert.Equal(1, exit);
        Assert.Contains("unknown-property", err, StringComparison.Ordinal);
    }

    [Fact]
    public async Task No_response_exits_2()
    {
        _device.Silent = true;
        var (exit, _, err) = await RunAsync("read", "1001", "av:1", "pv", "--address", Addr);
        Assert.Equal(2, exit);
        Assert.Contains("no reply", err, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Bad_object_exits_3()
    {
        var (exit, _, err) = await RunAsync("read", "1001", "bogus:1", "pv", "--address", Addr);
        Assert.Equal(3, exit);
        Assert.Contains("Unknown object type", err, StringComparison.Ordinal);
    }
}
