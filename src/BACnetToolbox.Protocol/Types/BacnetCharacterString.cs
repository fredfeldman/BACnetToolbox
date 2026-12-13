using System.Text;

namespace BACnetToolbox.Protocol;

/// <summary>
/// BACnet Character String [135 §20.2.9]. <see cref="Raw"/> keeps the encoded octets (after the
/// character-set octet, and after the code page for DBCS) so strings in sets we can't decode
/// (DBCS, JIS X 0208) and malformed strings still round-trip exactly.
/// </summary>
public sealed record BacnetCharacterString
{
    private static readonly System.Text.Encoding StrictUtf8 = new UTF8Encoding(false, true);
    private static readonly System.Text.Encoding Ucs4 = new UTF32Encoding(bigEndian: true, byteOrderMark: false);

    private BacnetCharacterString(CharacterSet set, string value, byte[] raw, ushort codePage, bool wellFormed)
    {
        CharacterSet = set;
        Value = value;
        Raw = raw;
        CodePage = codePage;
        IsWellFormed = wellFormed;
    }

    public CharacterSet CharacterSet { get; }

    /// <summary>Decoded text (best effort if <see cref="IsWellFormed"/> is false or the set can't be decoded).</summary>
    public string Value { get; }

    public ushort CodePage { get; }

    public bool IsWellFormed { get; }

    public IReadOnlyList<byte> Raw { get; }

    public static BacnetCharacterString Utf8(string value) => Create(CharacterSet.Utf8, value);

    public static BacnetCharacterString Create(CharacterSet set, string value)
    {
        var raw = set switch
        {
            CharacterSet.Utf8 => System.Text.Encoding.UTF8.GetBytes(value),
            CharacterSet.Ucs2 => System.Text.Encoding.BigEndianUnicode.GetBytes(value),
            CharacterSet.Ucs4 => Ucs4.GetBytes(value),
            CharacterSet.Iso88591 => System.Text.Encoding.Latin1.GetBytes(value),
            _ => throw new NotSupportedException($"Encoding text as {set} is not supported; use FromRaw."),
        };
        return new BacnetCharacterString(set, value, raw, 0, true);
    }

    /// <summary>Build from the octets that follow the character-set octet (and code page for DBCS).</summary>
    public static BacnetCharacterString FromRaw(CharacterSet set, ReadOnlySpan<byte> raw, ushort codePage = 0)
    {
        var bytes = raw.ToArray();
        string value;
        var ok = true;
        switch (set)
        {
            case CharacterSet.Utf8:
                try
                {
                    value = StrictUtf8.GetString(bytes);
                }
                catch (DecoderFallbackException)
                {
                    value = System.Text.Encoding.UTF8.GetString(bytes);
                    ok = false;
                }

                break;
            case CharacterSet.Ucs2:
                ok = bytes.Length % 2 == 0;
                value = System.Text.Encoding.BigEndianUnicode.GetString(bytes);
                break;
            case CharacterSet.Ucs4:
                ok = bytes.Length % 4 == 0;
                value = Ucs4.GetString(bytes);
                break;
            case CharacterSet.Iso88591:
                value = System.Text.Encoding.Latin1.GetString(bytes);
                break;
            default:
                // DBCS and JIS need code-page tables we don't ship; show Latin-1 as a hint.
                value = System.Text.Encoding.Latin1.GetString(bytes);
                ok = Enum.IsDefined(set);
                break;
        }

        return new BacnetCharacterString(set, value, bytes, codePage, ok);
    }

    public bool Equals(BacnetCharacterString? other) =>
        other is not null && CharacterSet == other.CharacterSet && CodePage == other.CodePage
        && ((IReadOnlyList<byte>)Raw).SequenceEqual(other.Raw);

    public override int GetHashCode() => HashCode.Combine(CharacterSet, CodePage, Value);

    public override string ToString() => Value;
}
