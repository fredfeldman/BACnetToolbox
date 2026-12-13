namespace BACnetToolbox.Integration.Tests;

/// <summary>
/// Two connected in-memory streams (System.IO.Pipelines). Used under TLS in the SC tests: antivirus web shields
/// intercept TCP even on loopback, and Windows' TLS 1.3 stalls on named pipes.
/// </summary>
internal sealed class Duplex(Stream read, Stream write) : Stream
{
    public static (Stream, Stream) Pair()
    {
        var a = new System.IO.Pipelines.Pipe();
        var b = new System.IO.Pipelines.Pipe();
        return (new Duplex(a.Reader.AsStream(), b.Writer.AsStream()), new Duplex(b.Reader.AsStream(), a.Writer.AsStream()));
    }
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() => write.Flush();
    public override Task FlushAsync(CancellationToken ct) => write.FlushAsync(ct);
    public override int Read(byte[] buffer, int offset, int count) => read.Read(buffer, offset, count);
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) => read.ReadAsync(buffer, ct);
    public override Task<int> ReadAsync(byte[] b, int o, int c, CancellationToken ct) => read.ReadAsync(b, o, c, ct);
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) { write.Write(buffer, offset, count); write.Flush(); }
    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) { await write.WriteAsync(buffer, ct); await write.FlushAsync(ct); }
    public override async Task WriteAsync(byte[] b, int o, int c, CancellationToken ct) { await write.WriteAsync(b.AsMemory(o, c), ct); await write.FlushAsync(ct); }
    protected override void Dispose(bool disposing) { if (disposing) { write.Dispose(); read.Dispose(); } base.Dispose(disposing); }
}
