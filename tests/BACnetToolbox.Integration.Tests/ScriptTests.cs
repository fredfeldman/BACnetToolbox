using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Emulation;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;
using BACnetToolbox.Scripting;
using Host = BACnetToolbox.Integration.Tests.EmulationTests.Host;

namespace BACnetToolbox.Integration.Tests;

/// <summary>C# device scripts (Roslyn) on an emulated device, over 127.0.0.1.</summary>
public sealed class ScriptTests
{
    private static readonly ObjectIdentifier Av1 = new(ObjectType.AnalogValue, 1);
    private static readonly ObjectIdentifier Av2 = new(ObjectType.AnalogValue, 2);
    private static readonly ObjectIdentifier Ao1 = new(ObjectType.AnalogOutput, 1);
    private static readonly ObjectIdentifier Ai2 = new(ObjectType.AnalogInput, 2);

    private static async Task<float> ReadAsync(Host h, ObjectIdentifier id) =>
        (await h.Client.ReadPropertyAsync(h.Address, id, PropertyIdentifier.PresentValue)) is [BacnetValue.RealValue r] ? r.Value : float.NaN;

    private static async Task<float> WaitForAsync(Host h, ObjectIdentifier id, Func<float, bool> condition)
    {
        var until = DateTime.UtcNow.AddSeconds(10);
        while (true)
        {
            var v = await ReadAsync(h, id);
            if (condition(v) || DateTime.UtcNow > until)
            {
                return v;
            }

            await Task.Delay(50);
        }
    }

    private static async Task<(DeviceScript Script, List<string> Log)> LoadAsync(Host h, string code, DeviceScriptOptions? options = null)
    {
        var script = new DeviceScript(h.Device, options);
        var log = new List<string>();
        script.Log += m => { lock (log) { log.Add(m); } };
        var errors = await script.LoadAsync(code);
        Assert.Empty(errors);
        return (script, log);
    }

    [Fact]
    public async Task Timers_and_write_handlers_drive_values()
    {
        await using var h = await Host.SimulatorAsync();
        var (script, _) = await LoadAsync(h, """
            var n = 0;
            Every(0.05, () => Obj("av:1").Value = ++n);
            OnWrite("ao:1", "present-value", w => Obj("av:2").Value = (w.Number ?? 0) * 2);
            """);
        await using var _ = script;

        Assert.True(await WaitForAsync(h, Av1, v => v >= 3) >= 3);

        await h.Client.WritePropertyAsync(h.Address, Ao1, PropertyIdentifier.PresentValue, [BacnetValue.Real(21)], 8);
        Assert.Equal(42, await WaitForAsync(h, Av2, v => v == 42));
        Assert.True(script.Running);
    }

    [Fact]
    public async Task OnWriting_can_deny_and_set_other_values_under_the_device_lock()
    {
        await using var h = await Host.SimulatorAsync();
        var (script, _) = await LoadAsync(h, """
            OnWriting("av:1", "present-value", w =>
            {
                Obj("av:2").Value = w.Number ?? -1;   // re-enters the device lock
                if (w.Number > 30) w.Deny("property:value-out-of-range");
            });
            """);
        await using var _ = script;

        var ex = await Assert.ThrowsAsync<BacnetServiceException>(() => h.Client.WritePropertyAsync(h.Address, Av1, PropertyIdentifier.PresentValue, [BacnetValue.Real(50)], 8));
        Assert.Equal(new BacnetError(ErrorClass.Property, ErrorCode.ValueOutOfRange), ex.BasicError);
        Assert.Equal(50, await ReadAsync(h, Av2));

        await h.Client.WritePropertyAsync(h.Address, Av1, PropertyIdentifier.PresentValue, [BacnetValue.Real(20)], 8);
        Assert.Equal(20, await ReadAsync(h, Av1));
    }

    [Fact]
    public async Task OnRequest_answers_with_errors_or_silence()
    {
        await using var h = await Host.SimulatorAsync();
        var (script, _) = await LoadAsync(h, """
            OnRequest(r =>
            {
                if (r.Targets("av:2", "description")) r.Error("property:read-access-denied");
                if (r.Targets("ai:2")) r.Drop();
            });
            """);
        await using var _ = script;

        var ex = await Assert.ThrowsAsync<BacnetServiceException>(() => h.Client.ReadPropertyAsync(h.Address, Av2, PropertyIdentifier.Description));
        Assert.Equal(new BacnetError(ErrorClass.Property, ErrorCode.ReadAccessDenied), ex.BasicError);
        await Assert.ThrowsAsync<TimeoutException>(() => h.Client.ReadPropertyAsync(h.Address, Ai2, PropertyIdentifier.PresentValue));

        // Everything else is answered as before.
        await h.Client.ReadPropertyAsync(h.Address, Av2, PropertyIdentifier.PresentValue);
    }

    [Theory]
    [InlineData("Every(0.05, () => { while (true) { } });")]
    [InlineData("int Deep(int n) => Deep(n + 1) + 1; Every(0.05, () => Deep(0));")]
    [InlineData("void Spin() { for (;;) { } } OnWrite(w => Spin());")]
    public async Task A_runaway_script_is_stopped_and_the_device_keeps_answering(string code)
    {
        await using var h = await Host.SimulatorAsync();
        var (script, log) = await LoadAsync(h, code);
        await using var _ = script;

        if (code.Contains("OnWrite", StringComparison.Ordinal))
        {
            await h.Client.WritePropertyAsync(h.Address, Av1, PropertyIdentifier.PresentValue, [BacnetValue.Real(1)], 8);
        }

        var until = DateTime.UtcNow.AddSeconds(10);
        while (script.Running && DateTime.UtcNow < until)
        {
            await Task.Delay(50);
        }

        Assert.False(script.Running);
        Assert.Contains("stopped", script.StoppedReason, StringComparison.OrdinalIgnoreCase);
        lock (log)
        {
            Assert.Contains(log, l => l.Contains("stopped", StringComparison.OrdinalIgnoreCase));
        }

        await h.Client.ReadPropertyAsync(h.Address, Av1, PropertyIdentifier.PresentValue);
    }

    [Fact]
    public async Task A_runaway_start_is_stopped()
    {
        await using var h = await Host.SimulatorAsync();
        await using var script = new DeviceScript(h.Device, new DeviceScriptOptions { StartLimit = TimeSpan.FromMilliseconds(200) });
        var errors = await script.LoadAsync("var i = 0; while (true) { i++; }");
        Assert.NotEmpty(errors);
        Assert.False(script.Running);
    }

    [Fact]
    public async Task A_version_that_does_not_compile_leaves_the_running_one()
    {
        await using var h = await Host.SimulatorAsync();
        var (script, _) = await LoadAsync(h, """Every(0.05, () => Obj("av:1").Value = 1);""");
        await using var _ = script;
        Assert.Equal(1, await WaitForAsync(h, Av1, v => v == 1));

        var errors = await script.LoadAsync("""
            Every(0.05, () => Obj("av:1").Value = 2);
            Obj("av:1").Valu = 3;
            """);
        Assert.Contains(errors, e => e.StartsWith("line 2:", StringComparison.Ordinal));
        Assert.True(script.Running);
        await Task.Delay(200);
        Assert.Equal(1, await ReadAsync(h, Av1));

        Assert.Empty(await script.LoadAsync("""Every(0.05, () => Obj("av:1").Value = 3);"""));
        Assert.Equal(3, await WaitForAsync(h, Av1, v => v == 3));
    }

    [Fact]
    public async Task A_script_file_is_reloaded_when_saved()
    {
        var dir = Directory.CreateTempSubdirectory("bactb-script-");
        try
        {
            var path = Path.Combine(dir.FullName, "device.csx");
            await File.WriteAllTextAsync(path, """Every(0.05, () => Obj("av:1").Value = 5);""");
            var profile = DeviceProfile.Parse("""{ "device": { "instance": 1 }, "scriptFile": "device.csx" }""");
            profile.BaseDirectory = dir.FullName;
            Assert.True(profile.HasScript);
            Assert.Equal(path, profile.ScriptPath);

            await using var h = await Host.SimulatorAsync();
            await using var running = await ProfileScript.StartAsync(h.Device, profile);
            Assert.NotNull(running);
            Assert.Equal(5, await WaitForAsync(h, Av1, v => v == 5));

            await File.WriteAllTextAsync(path, """Every(0.05, () => Obj("av:1").Value = 6);""");
            Assert.Equal(6, await WaitForAsync(h, Av1, v => v == 6));
            Assert.True(running!.Reloads >= 1);
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public void Profiles_keep_inline_scripts()
    {
        var profile = DeviceProfile.Parse("""{ "device": { "instance": 1 }, "script": "Log(\"hi\");" }""");
        Assert.True(profile.HasScript);
        Assert.Equal("Log(\"hi\");", profile.ReadScript());
        Assert.Equal("Log(\"hi\");", DeviceProfile.Parse(profile.ToJson()).Script);
        Assert.Empty(DeviceScript.Compile(profile.ReadScript()!).Errors);
    }
}
