using BACnetToolbox.Protocol.Encoding;

namespace BACnetToolbox.Protocol.Services;

/// <summary>A BACnet production (service body or constructed datatype) that can encode and decode itself.</summary>
public interface IBacnetCodec<TSelf>
    where TSelf : IBacnetCodec<TSelf>
{
    void Encode(BacnetWriter w);

    /// <summary>Strict decode; throws <see cref="BacnetDecodeException"/> on bad input.</summary>
    static abstract TSelf Decode(BacnetReader r);
}

/// <summary>A service request, ACK or error body.</summary>
public interface IBacnetService<TSelf> : IBacnetCodec<TSelf>
    where TSelf : IBacnetService<TSelf>
{
}

public static class ServiceCodec
{
    public static byte[] Encode<T>(T service)
        where T : IBacnetCodec<T>
    {
        var w = new BacnetWriter();
        service.Encode(w);
        return w.ToArray();
    }

    /// <summary>Decode a whole service body. Trailing octets are an error.</summary>
    public static DecodeResult<T> Decode<T>(ReadOnlyMemory<byte> data, int baseOffset = 0)
        where T : IBacnetCodec<T>
    {
        var r = new BacnetReader(data, baseOffset);
        try
        {
            var value = T.Decode(r);
            return r.EndOfData
                ? DecodeResult<T>.Ok(value)
                : DecodeResult<T>.Fail(r.AbsolutePosition, $"{r.Remaining} unexpected octets after {typeof(T).Name}");
        }
        catch (BacnetDecodeException ex)
        {
            return DecodeResult<T>.Fail(ex.Offset, ex.Reason);
        }
    }

    internal static uint ToUInt32(ulong v, int at, string what) =>
        v <= uint.MaxValue ? (uint)v : throw new BacnetDecodeException(at, $"{what} {v} exceeds 32 bits");
}
