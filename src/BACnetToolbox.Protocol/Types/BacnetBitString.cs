using System.Text;

namespace BACnetToolbox.Protocol;

/// <summary>BACnet Bit String [135 §20.2.10]. Bit 0 is the first (most significant) bit on the wire.</summary>
public sealed class BacnetBitString : IEquatable<BacnetBitString>
{
    private readonly bool[] _bits;

    public BacnetBitString(IEnumerable<bool> bits) => _bits = bits.ToArray();

    public int Count => _bits.Length;

    public bool this[int index] => _bits[index];

    /// <summary>Parse "10101" (bit 0 first).</summary>
    public static BacnetBitString Parse(string bits) =>
        new(bits.Where(c => c is '0' or '1').Select(c => c == '1'));

    public IReadOnlyList<bool> Bits => _bits;

    /// <summary>Indexes of the bits that are set, e.g. for Protocol_Services_Supported.</summary>
    public IEnumerable<int> SetBits() => Enumerable.Range(0, _bits.Length).Where(i => _bits[i]);

    public bool Equals(BacnetBitString? other) => other is not null && _bits.AsSpan().SequenceEqual(other._bits);

    public override bool Equals(object? obj) => Equals(obj as BacnetBitString);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(_bits.Length);
        foreach (var b in _bits)
        {
            hash.Add(b);
        }

        return hash.ToHashCode();
    }

    public override string ToString()
    {
        var sb = new StringBuilder(_bits.Length);
        foreach (var b in _bits)
        {
            sb.Append(b ? '1' : '0');
        }

        return sb.ToString();
    }
}
