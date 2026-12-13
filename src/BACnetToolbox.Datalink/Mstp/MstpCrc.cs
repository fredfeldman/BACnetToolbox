namespace BACnetToolbox.Datalink.Mstp;

/// <summary>
/// MS/TP checksums [135 Annex G]: the header CRC-8 (x^8 + x^7 + 1), the data CRC-16 (CRC-CCITT, reflected)
/// and the CRC-32K (Koopman) used by COBS-encoded extended frames [135 §9.10, Annex G.3].
/// Each is sent as the ones-complement of the register; running the receiver's register over the data
/// plus the sent checksum leaves a fixed residue.
/// </summary>
public static class MstpCrc
{
    /// <summary>Header register after the five header octets and the header CRC octet of a good frame.</summary>
    public const byte HeaderResidue = 0x55;

    /// <summary>Data register after the data and both CRC octets (LSB first) of a good frame.</summary>
    public const ushort DataResidue = 0xF0B8;

    /// <summary>CRC-32K register after the encoded data and the four CRC octets (LSB first).</summary>
    public const uint Crc32KResidue = 0x0843323B;

    private const uint Crc32KPolynomial = 0xEB31D82E; // reflected form of 0x741B8CD7

    private static readonly uint[] Crc32KTable = BuildCrc32KTable();

    public static byte HeaderStep(byte crc, byte data)
    {
        var c = (ushort)(crc ^ data);
        c = (ushort)(c ^ (c << 1) ^ (c << 2) ^ (c << 3) ^ (c << 4) ^ (c << 5) ^ (c << 6) ^ (c << 7));
        return (byte)((c & 0xFE) ^ ((c >> 8) & 1));
    }

    /// <summary>The header CRC octet to send for frame type, destination, source and the two length octets.</summary>
    public static byte Header(ReadOnlySpan<byte> header)
    {
        byte crc = 0xFF;
        foreach (var b in header)
        {
            crc = HeaderStep(crc, b);
        }

        return (byte)~crc;
    }

    public static ushort DataStep(ushort crc, byte data)
    {
        var low = (ushort)((crc & 0xFF) ^ data);
        return (ushort)((crc >> 8) ^ (low << 8) ^ (low << 3) ^ (low << 12) ^ (low >> 4) ^ (low & 0x0F) ^ ((low & 0x0F) << 7));
    }

    /// <summary>The data CRC to send (low octet first).</summary>
    public static ushort Data(ReadOnlySpan<byte> data)
    {
        ushort crc = 0xFFFF;
        foreach (var b in data)
        {
            crc = DataStep(crc, b);
        }

        return (ushort)~crc;
    }

    public static uint Crc32KStep(uint crc, byte data) => (crc >> 8) ^ Crc32KTable[(crc ^ data) & 0xFF];

    /// <summary>The CRC-32K to send (low octet first).</summary>
    public static uint Crc32K(ReadOnlySpan<byte> data)
    {
        var crc = 0xFFFFFFFFu;
        foreach (var b in data)
        {
            crc = Crc32KStep(crc, b);
        }

        return ~crc;
    }

    private static uint[] BuildCrc32KTable()
    {
        var table = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            var crc = i;
            for (var bit = 0; bit < 8; bit++)
            {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ Crc32KPolynomial : crc >> 1;
            }

            table[i] = crc;
        }

        return table;
    }
}

/// <summary>
/// Consistent Overhead Byte Stuffing as MS/TP uses it for extended frames [135 §9.10, Annex T]: standard
/// COBS with every output octet XORed with 0x55, so the encoded field never contains the preamble octet.
/// </summary>
public static class MstpCobs
{
    public const byte Mask = 0x55;

    public static byte[] Encode(ReadOnlySpan<byte> data)
    {
        var output = new byte[data.Length + (data.Length / 254) + 2];
        var codeIndex = 0;
        var write = 1;
        byte code = 1;
        byte lastCode = 0;
        foreach (var b in data)
        {
            if (b != 0)
            {
                output[write++] = (byte)(b ^ Mask);
                code++;
                if (code != 255)
                {
                    continue;
                }
            }

            lastCode = code;
            output[codeIndex] = (byte)(code ^ Mask);
            codeIndex = write++;
            code = 1;
        }

        if (lastCode == 255 && code == 1)
        {
            // A full 254-octet block ended the data: no trailing code octet.
            write--;
        }
        else
        {
            output[codeIndex] = (byte)(code ^ Mask);
        }

        return output.AsSpan(0, write).ToArray();
    }

    /// <summary>Decode; null when a code octet is zero or points past the end.</summary>
    public static byte[]? Decode(ReadOnlySpan<byte> encoded)
    {
        var output = new byte[encoded.Length];
        var read = 0;
        var write = 0;
        while (read < encoded.Length)
        {
            var code = (byte)(encoded[read++] ^ Mask);
            if (code == 0 || read + code - 1 > encoded.Length)
            {
                return null;
            }

            for (var i = 1; i < code; i++)
            {
                output[write++] = (byte)(encoded[read++] ^ Mask);
            }

            if (code != 255 && read < encoded.Length)
            {
                output[write++] = 0;
            }
        }

        return output.AsSpan(0, write).ToArray();
    }
}
