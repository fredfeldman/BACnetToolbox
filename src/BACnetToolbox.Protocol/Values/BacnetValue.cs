using System.Globalization;

namespace BACnetToolbox.Protocol;

/// <summary>
/// A decoded BACnet value. Application-tagged primitives get a typed case. Context-tagged data
/// that can't be typed without knowing the property's datatype stays raw (<see cref="ContextValue"/>),
/// and opening/closing blocks become <see cref="ConstructedValue"/>, so any property value decodes
/// losslessly and re-encodes to the same bytes.
/// </summary>
public abstract record BacnetValue
{
    private protected BacnetValue()
    {
    }

    public sealed record NullValue : BacnetValue
    {
        public static readonly NullValue Instance = new();

        public override string ToString() => "NULL";
    }

    public sealed record BooleanValue(bool Value) : BacnetValue
    {
        public override string ToString() => Value ? "TRUE" : "FALSE";
    }

    public sealed record UnsignedValue(ulong Value) : BacnetValue
    {
        public override string ToString() => Value.ToString(CultureInfo.InvariantCulture);
    }

    public sealed record SignedValue(long Value) : BacnetValue
    {
        public override string ToString() => Value.ToString(CultureInfo.InvariantCulture);
    }

    public sealed record RealValue(float Value) : BacnetValue
    {
        public override string ToString() => Value.ToString("R", CultureInfo.InvariantCulture);
    }

    public sealed record DoubleValue(double Value) : BacnetValue
    {
        public override string ToString() => Value.ToString("R", CultureInfo.InvariantCulture);
    }

    public sealed record OctetStringValue(byte[] Value) : BacnetValue
    {
        public bool Equals(OctetStringValue? other) => other is not null && Value.AsSpan().SequenceEqual(other.Value);

        public override int GetHashCode() => Value.Length;

        public override string ToString() => "X'" + Convert.ToHexString(Value) + "'";
    }

    public sealed record CharacterStringValue(BacnetCharacterString Value) : BacnetValue
    {
        public override string ToString() => "\"" + Value.Value + "\"";
    }

    public sealed record BitStringValue(BacnetBitString Value) : BacnetValue
    {
        public override string ToString() => "B'" + Value + "'";
    }

    public sealed record EnumeratedValue(uint Value) : BacnetValue
    {
        public override string ToString() => Value.ToString(CultureInfo.InvariantCulture);
    }

    public sealed record DateValue(BacnetDate Value) : BacnetValue
    {
        public override string ToString() => Value.ToString();
    }

    public sealed record TimeValue(BacnetTime Value) : BacnetValue
    {
        public override string ToString() => Value.ToString();
    }

    public sealed record ObjectIdValue(ObjectIdentifier Value) : BacnetValue
    {
        public override string ToString() => "(" + Value + ")";
    }

    /// <summary>Context-tagged primitive whose type depends on the surrounding production.</summary>
    public sealed record ContextValue(byte TagNumber, byte[] Content) : BacnetValue
    {
        public bool Equals(ContextValue? other) =>
            other is not null && TagNumber == other.TagNumber && Content.AsSpan().SequenceEqual(other.Content);

        public override int GetHashCode() => HashCode.Combine(TagNumber, Content.Length);

        public override string ToString() => $"[{TagNumber}] X'{Convert.ToHexString(Content)}'";
    }

    /// <summary>Opening tag [n] … closing tag [n] with the values in between.</summary>
    public sealed record ConstructedValue(byte TagNumber, IReadOnlyList<BacnetValue> Items) : BacnetValue
    {
        public bool Equals(ConstructedValue? other) =>
            other is not null && TagNumber == other.TagNumber && Items.SequenceEqual(other.Items);

        public override int GetHashCode() => HashCode.Combine(TagNumber, Items.Count);

        public override string ToString() => $"[{TagNumber}]{{ {string.Join(", ", Items)} }}";
    }

    public static BacnetValue Null => NullValue.Instance;

    public static BacnetValue Of(bool v) => new BooleanValue(v);

    public static BacnetValue Unsigned(ulong v) => new UnsignedValue(v);

    public static BacnetValue Signed(long v) => new SignedValue(v);

    public static BacnetValue Real(float v) => new RealValue(v);

    public static BacnetValue Double(double v) => new DoubleValue(v);

    public static BacnetValue Enumerated(uint v) => new EnumeratedValue(v);

    public static BacnetValue String(string v) => new CharacterStringValue(BacnetCharacterString.Utf8(v));

    public static BacnetValue ObjectId(ObjectType type, uint instance) => new ObjectIdValue(new ObjectIdentifier(type, instance));
}
