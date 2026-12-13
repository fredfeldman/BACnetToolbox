namespace BACnetToolbox.Protocol.Tests;

internal static class Hex
{
    /// <summary>"0C 00 00 00 05" → bytes. Spaces and dashes are ignored.</summary>
    public static byte[] Parse(string hex) => Convert.FromHexString(hex.Replace(" ", "", StringComparison.Ordinal).Replace("-", "", StringComparison.Ordinal));

    public static string Of(ReadOnlySpan<byte> bytes) => Convert.ToHexString(bytes);
}
