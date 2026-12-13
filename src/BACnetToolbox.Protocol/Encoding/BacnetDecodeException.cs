namespace BACnetToolbox.Protocol.Encoding;

/// <summary>
/// Thrown by the strict readers when the octets don't match the expected production.
/// <see cref="Offset"/> is the absolute position in the buffer handed to the decoder, so the UI
/// can highlight where decoding broke. Public entry points catch this and return a
/// <see cref="DecodeResult{T}"/> instead of throwing.
/// </summary>
public sealed class BacnetDecodeException : Exception
{
    public BacnetDecodeException()
    {
    }

    public BacnetDecodeException(string message)
        : base(message)
    {
    }

    public BacnetDecodeException(string message, Exception inner)
        : base(message, inner)
    {
    }

    public BacnetDecodeException(int offset, string message)
        : base($"@{offset}: {message}")
    {
        Offset = offset;
        Reason = message;
    }

    public int Offset { get; }

    public string Reason { get; } = string.Empty;
}

/// <summary>Result of a decode: the value, or the offset and reason where it failed.</summary>
public readonly record struct DecodeResult<T>(T? Value, DecodeError? Error)
{
    public bool Success => Error is null;

    public static DecodeResult<T> Ok(T value) => new(value, null);

    public static DecodeResult<T> Fail(int offset, string reason) => new(default, new DecodeError(offset, reason));

    public T ValueOrThrow() => Success ? Value! : throw new BacnetDecodeException(Error!.Offset, Error.Reason);
}

public sealed record DecodeError(int Offset, string Reason)
{
    public override string ToString() => $"@{Offset}: {Reason}";
}
