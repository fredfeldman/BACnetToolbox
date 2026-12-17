using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Explorer;

/// <summary>An audit notification heard on the network, with where it came from.</summary>
public sealed record AuditHeard(DateTime TimeUtc, BacnetAddress From, bool Confirmed, AuditNotification Notification);

/// <summary>
/// Reading audit logs [135-2020 §13.19–13.21]: AuditLogQuery with paging, and listening for audit notifications sent
/// to this PC. Nothing here changes a device.
/// </summary>
public sealed class AuditLogs(BacnetClient client)
{
    /// <summary>One AuditLogQuery: up to <paramref name="count"/> matching records from <paramref name="start"/> on.</summary>
    public async Task<AuditLogQueryAck> QueryAsync(BacnetAddress device, ObjectIdentifier log, AuditLogQueryParameters query, ulong? start, ushort count, CancellationToken cancellationToken = default)
    {
        var reply = await client.SendConfirmedAsync(device, ConfirmedService.AuditLogQuery, ServiceCodec.Encode(new AuditLogQueryRequest(log, query, start, count)), cancellationToken).ConfigureAwait(false);
        var data = reply.ServiceData ?? throw new InvalidDataException("AuditLogQuery got a SimpleACK where a ComplexACK was expected.");
        var decoded = ServiceCodec.Decode<AuditLogQueryAck>(data);
        return decoded.Success ? decoded.Value! : throw new InvalidDataException($"AuditLogQuery-ACK did not decode: {decoded.Error}");
    }

    /// <summary>
    /// Every matching record, page by page (start at the last sequence number + 1) until the device says there are no
    /// more or <paramref name="max"/> records are read. Returns the records and whether the log was read to its end.
    /// </summary>
    public async Task<(IReadOnlyList<AuditLogRecordResult> Records, bool Complete)> QueryAllAsync(BacnetAddress device, ObjectIdentifier log, AuditLogQueryParameters query, ulong? start = null,
        int max = 1000, ushort pageSize = 50, IProgress<int>? progress = null, CancellationToken cancellationToken = default)
    {
        var all = new List<AuditLogRecordResult>();
        while (true)
        {
            var page = await QueryAsync(device, log, query, start, (ushort)Math.Min(pageSize, Math.Max(1, max - all.Count)), cancellationToken).ConfigureAwait(false);
            all.AddRange(page.Records);
            progress?.Report(all.Count);
            if (page.NoMoreItems || page.Records.Count == 0)
            {
                return (all, true);
            }

            if (all.Count >= max)
            {
                return (all, false);
            }

            var next = page.Records[^1].SequenceNumber + 1;
            if (start is { } s && next <= s)
            {
                throw new InvalidDataException("The device returned the same records again; stopping.");
            }

            start = next;
        }
    }

    /// <summary>The Audit Log objects in a device's Object_List.</summary>
    public static async Task<IReadOnlyList<ObjectIdentifier>> FindAsync(DeviceExplorer explorer, BacnetAddress address, ObjectIdentifier device, CancellationToken cancellationToken = default) =>
        [.. (await explorer.ReadObjectListAsync(address, device, cancellationToken: cancellationToken).ConfigureAwait(false)).Where(o => o.Type == ObjectType.AuditLog)];

    /// <summary>
    /// Audit notifications sent to this PC (unconfirmed, and confirmed ones, which are acknowledged) for
    /// <paramref name="listen"/>; each is passed to <paramref name="heard"/> as it arrives.
    /// </summary>
    public async Task<IReadOnlyList<AuditHeard>> ListenAsync(TimeSpan listen, Action<AuditHeard>? heard = null, CancellationToken cancellationToken = default)
    {
        var all = new List<AuditHeard>();
        void Add(BacnetAddress from, bool confirmed, AuditNotificationRequest req)
        {
            foreach (var n in req.Notifications)
            {
                var h = new AuditHeard(DateTime.UtcNow, from, confirmed, n);
                lock (all)
                {
                    all.Add(h);
                }

                heard?.Invoke(h);
            }
        }

        void Unconfirmed(UnconfirmedReceived u)
        {
            if (u.Decoded is AuditNotificationRequest req)
            {
                Add(u.Source, false, req);
            }
        }

        void Confirmed(ApduReceived e)
        {
            if (e.Apdu is ConfirmedRequestPdu { Service: ConfirmedService.ConfirmedAuditNotification, Segmented: false } c
                && ServiceCodec.Decode<AuditNotificationRequest>(c.ServiceData) is { Success: true, Value: { } req })
            {
                _ = client.Network.SendApduAsync(e.Source, new SimpleAckPdu(c.InvokeId, c.Service), false, cancellationToken: CancellationToken.None).AsTask();
                Add(e.Source, true, req);
            }
        }

        using var claim = client.Answer(ConfirmedService.ConfirmedAuditNotification);
        client.UnconfirmedRequestReceived += Unconfirmed;
        client.ConfirmedRequestReceived += Confirmed;
        try
        {
            await Task.Delay(listen, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            client.UnconfirmedRequestReceived -= Unconfirmed;
            client.ConfirmedRequestReceived -= Confirmed;
        }

        lock (all)
        {
            return [.. all];
        }
    }

    /// <summary>Operation names as the CLI and API take them: write, create, delete, device-reset …</summary>
    public static AuditOperation ParseOperation(string text)
    {
        var key = text.Trim().Replace("-", "", StringComparison.Ordinal).Replace("_", "", StringComparison.Ordinal);
        return Enum.TryParse<AuditOperation>(key, ignoreCase: true, out var op) && Enum.IsDefined(op) && !uint.TryParse(text, out _)
            ? op
            : throw new FormatException($"Unknown audit operation '{text}': use {string.Join(", ", Enum.GetValues<AuditOperation>().Select(BacnetNames.Of))}.");
    }
}
