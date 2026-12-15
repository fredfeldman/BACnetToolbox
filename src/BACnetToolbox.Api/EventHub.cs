using System.Threading.Channels;

namespace BACnetToolbox.Api;

/// <summary>One event on the stream: device heard, COV value, connection change, job progress, log line.</summary>
public sealed record ApiEvent(long Id, string Type, DateTime TimeUtc, object Data);

/// <summary>
/// Fans events out to the clients on <c>GET /events</c>. Each client has its own bounded queue: a slow client loses its
/// oldest events rather than holding up the bus or the other clients.
/// </summary>
public sealed class EventHub
{
    /// <summary>Events kept per client before the oldest are dropped.</summary>
    public const int QueueLength = 1000;

    private readonly Lock _lock = new();
    private readonly List<Channel<ApiEvent>> _subscribers = [];
    private long _id;

    public int Subscribers
    {
        get
        {
            lock (_lock)
            {
                return _subscribers.Count;
            }
        }
    }

    public void Publish(string type, object data)
    {
        var e = new ApiEvent(Interlocked.Increment(ref _id), type, DateTime.UtcNow, data);
        lock (_lock)
        {
            foreach (var s in _subscribers)
            {
                s.Writer.TryWrite(e);
            }
        }
    }

    /// <summary>A queue of the events from now on; dispose the subscription to leave.</summary>
    public Subscription Subscribe()
    {
        var channel = Channel.CreateBounded<ApiEvent>(new BoundedChannelOptions(QueueLength) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true });
        lock (_lock)
        {
            _subscribers.Add(channel);
        }

        return new Subscription(this, channel);
    }

    /// <summary>End every stream (the server is stopping).</summary>
    public void CompleteAll()
    {
        lock (_lock)
        {
            foreach (var s in _subscribers)
            {
                s.Writer.TryComplete();
            }

            _subscribers.Clear();
        }
    }

    private void Remove(Channel<ApiEvent> channel)
    {
        lock (_lock)
        {
            _subscribers.Remove(channel);
        }

        channel.Writer.TryComplete();
    }

    public sealed class Subscription(EventHub hub, Channel<ApiEvent> channel) : IDisposable
    {
        public ChannelReader<ApiEvent> Reader => channel.Reader;

        public void Dispose() => hub.Remove(channel);
    }
}
