namespace BACnetToolbox.Protocol.Encoding;

public enum TagKind : byte
{
    Primitive,
    Opening,
    Closing,
}

/// <summary>
/// A decoded tag header [135 §20.2.1]. For an application-tagged Boolean the value is carried in
/// <see cref="LengthValueType"/> and there are no content octets.
/// </summary>
/// <param name="Number">Tag number (0–254).</param>
/// <param name="IsContext">Class bit: true = context-specific, false = application.</param>
/// <param name="Kind">Primitive, opening or closing.</param>
/// <param name="LengthValueType">Length of the content, or the Boolean value for application Booleans.</param>
/// <param name="HeaderLength">Octets used by the tag header itself (1–7).</param>
public readonly record struct Tag(byte Number, bool IsContext, TagKind Kind, uint LengthValueType, int HeaderLength)
{
    public bool IsApplicationBoolean => !IsContext && Kind == TagKind.Primitive && Number == (byte)ApplicationTag.Boolean;

    /// <summary>Number of content octets after the header.</summary>
    public int ContentLength => Kind != TagKind.Primitive || IsApplicationBoolean ? 0 : (int)LengthValueType;

    public int TotalLength => HeaderLength + ContentLength;

    public bool IsOpening(byte number) => IsContext && Kind == TagKind.Opening && Number == number;

    public bool IsClosing(byte number) => IsContext && Kind == TagKind.Closing && Number == number;

    public bool IsContextPrimitive(byte number) => IsContext && Kind == TagKind.Primitive && Number == number;

    public bool IsApplication(ApplicationTag tag) => !IsContext && Kind == TagKind.Primitive && Number == (byte)tag;

    public override string ToString() => Kind switch
    {
        TagKind.Opening => $"open[{Number}]",
        TagKind.Closing => $"close[{Number}]",
        _ when IsContext => $"[{Number}] L={LengthValueType}",
        _ when IsApplicationBoolean => $"Boolean={LengthValueType}",
        _ => $"{(Number <= 12 ? ((ApplicationTag)Number).ToString() : $"app{Number}")} L={LengthValueType}",
    };
}
