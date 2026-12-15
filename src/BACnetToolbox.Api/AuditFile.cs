using System.Text.Json;

namespace BACnetToolbox.Api;

/// <summary>
/// The API's audit trail: one JSON line per request that changes something (connect, disconnect, writes,
/// subscriptions, device control) with the time, client, address, level, action and outcome. Appended, never
/// rewritten; passwords and tokens are never written.
/// </summary>
public sealed class AuditFile(string path)
{
    private readonly Lock _lock = new();

    public string Path { get; } = System.IO.Path.GetFullPath(path);

    internal void Write(ApiChange change, string outcome)
    {
        var line = JsonSerializer.Serialize(new Entry(DateTime.UtcNow, change.Client, change.Address, ApiEndpoints.Name(change.Level), change.Action, outcome), ApiServer.Json);
        lock (_lock)
        {
            if (System.IO.Path.GetDirectoryName(Path) is { Length: > 0 } dir)
            {
                Directory.CreateDirectory(dir);
            }

            File.AppendAllText(Path, line + Environment.NewLine);
        }
    }

    private sealed record Entry(DateTime TimeUtc, string Client, string Address, string Level, string Action, string Outcome);
}
