using BACnetToolbox.Engine.Emulation;
using BACnetToolbox.Engine.Simulator;

namespace BACnetToolbox.Scripting;

/// <summary>
/// The script of a device profile, running on its emulated device. A script file (<see cref="DeviceProfile.ScriptFile"/>)
/// is watched: saving it reloads the script live (a version that does not compile leaves the running one alone).
/// </summary>
public sealed class ProfileScript : IAsyncDisposable
{
    private static readonly TimeSpan Debounce = TimeSpan.FromMilliseconds(300);

    private readonly FileSystemWatcher? _watcher;
    private readonly SemaphoreSlim _loading = new(1, 1);
    private readonly string _name;
    private readonly string? _path;
    private CancellationTokenSource? _pending;
    private bool _disposed;

    private ProfileScript(DeviceScript script, DeviceProfile profile)
    {
        Script = script;
        _path = profile.ScriptPath;
        _name = _path is null ? $"device {script.Device.Id.Instance} script" : Path.GetFileName(_path);
        if (_path is not null && Path.GetDirectoryName(_path) is { } dir && Directory.Exists(dir))
        {
            _watcher = new FileSystemWatcher(dir, Path.GetFileName(_path)) { NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.FileName | NotifyFilters.Size };
            _watcher.Changed += (_, _) => Schedule();
            _watcher.Created += (_, _) => Schedule();
            _watcher.Renamed += (_, _) => Schedule();
            _watcher.EnableRaisingEvents = true;
        }
    }

    public DeviceScript Script { get; }

    /// <summary>Times the script was reloaded after its file changed.</summary>
    public int Reloads { get; private set; }

    /// <summary>
    /// Start <paramref name="profile"/>'s script on <paramref name="device"/>. Null if the profile has none.
    /// Compile errors go to <paramref name="log"/>; the device runs on without the script until a good version is saved.
    /// </summary>
    public static async Task<ProfileScript?> StartAsync(SimulatedDevice device, DeviceProfile profile, Action<string>? log = null, DeviceScriptOptions? options = null)
    {
        if (!profile.HasScript)
        {
            return null;
        }

        var script = new DeviceScript(device, options);
        if (log is not null)
        {
            script.Log += log;
        }

        var host = new ProfileScript(script, profile);
        string code;
        try
        {
            code = profile.ReadScript() ?? "";
        }
        catch (IOException ex)
        {
            log?.Invoke($"{host._name}: {ex.Message}");
            return host;
        }

        await script.LoadAsync(code, host._name).ConfigureAwait(false);
        return host;
    }

    /// <summary>Reload the script now (what the file watcher does after a save).</summary>
    public async Task<IReadOnlyList<string>> ReloadAsync()
    {
        if (_path is null)
        {
            return [];
        }

        await _loading.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_disposed)
            {
                return [];
            }

            var code = await ReadSharedAsync(_path).ConfigureAwait(false);
            Reloads++;
            Script.Write("Script file changed: reloading " + _name);
            return await Script.LoadAsync(code, _name).ConfigureAwait(false);
        }
        catch (IOException ex)
        {
            return [ex.Message];
        }
        finally
        {
            _loading.Release();
        }
    }

    private void Schedule()
    {
        var cts = new CancellationTokenSource();
        Interlocked.Exchange(ref _pending, cts)?.Cancel();
        _ = Task.Delay(Debounce, cts.Token).ContinueWith(
            t =>
            {
                if (!t.IsCanceled)
                {
                    _ = ReloadAsync();
                }
            },
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    /// <summary>Editors save in steps: retry a moment if the file is still locked.</summary>
    private static async Task<string> ReadSharedAsync(string path)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(stream);
                return await reader.ReadToEndAsync().ConfigureAwait(false);
            }
            catch (IOException) when (attempt < 5)
            {
                await Task.Delay(100).ConfigureAwait(false);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        _watcher?.Dispose();
        Interlocked.Exchange(ref _pending, null)?.Cancel();
        await _loading.WaitAsync().ConfigureAwait(false);
        try
        {
            _disposed = true;
        }
        finally
        {
            _loading.Release();
        }

        await Script.DisposeAsync().ConfigureAwait(false);
        _loading.Dispose();
    }
}
