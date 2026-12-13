using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Encoding;

namespace BACnetToolbox.Engine.Explorer;

/// <summary>
/// Rewrites the log records of a ReadRange-ACK sent by devices built on the YABE / System.IO.BACnet
/// library, whose <c>EncodeLogRecord</c> breaks BACnetLogRecord [135 §12.25.14] in two ways:
/// <list type="bullet">
/// <item>the log-datum choice is sent with an application tag whose number is the choice (e.g.
/// unsigned-value <c>41 0F</c> instead of <c>49 0F</c>; a Boolean even carries a content octet);</item>
/// <item>status-flags is sent as <c>[2]{application BIT STRING}</c> instead of a context [2] BIT STRING.</item>
/// </list>
/// The repair only touches those two shapes; anything else is copied as is.
/// </summary>
public static class LogRecordRepair
{
    /// <summary>The repaired ReadRange-ACK service data, or null if it is not shaped like one.</summary>
    public static byte[]? RepairReadRangeAck(ReadOnlyMemory<byte> serviceData)
    {
        try
        {
            var src = serviceData.Span;
            var r = new BacnetReader(serviceData);
            var output = new List<byte>(serviceData.Length);

            // Object, property, optional index, result flags, item count: all context primitives.
            while (!r.NextIsOpening(5))
            {
                var t = r.PeekTag();
                if (t.Kind != TagKind.Primitive)
                {
                    return null;
                }

                Copy(src, r, t.TotalLength, output);
            }

            Copy(src, r, 1, output); // open[5]
            while (!r.NextIsClosing(5))
            {
                if (!r.NextIsOpening(0))
                {
                    return null;
                }

                CopyConstructed(src, r, output);
                if (r.NextIsOpening(1))
                {
                    Copy(src, r, 1, output);
                    var datum = r.PeekTag();
                    if (!datum.IsContext && datum.Kind == TagKind.Primitive)
                    {
                        // Application tag N → context tag N; the content length is the L/V/T even for a Boolean.
                        output.Add((byte)(src[r.Position] | 0x08));
                        output.AddRange(src.Slice(r.Position + 1, datum.HeaderLength - 1 + (int)datum.LengthValueType));
                        r.Position += datum.HeaderLength + (int)datum.LengthValueType;
                    }
                    else
                    {
                        while (!r.NextIsClosing(1))
                        {
                            var inner = r.PeekTag();
                            if (inner.Kind == TagKind.Opening)
                            {
                                CopyConstructed(src, r, output);
                            }
                            else
                            {
                                Copy(src, r, inner.TotalLength, output);
                            }
                        }
                    }

                    if (!r.NextIsClosing(1))
                    {
                        return null;
                    }

                    Copy(src, r, 1, output);
                }

                if (r.NextIsOpening(2))
                {
                    r.Position++;
                    var bits = r.PeekTag();
                    if (!bits.IsApplication(ApplicationTag.BitString))
                    {
                        return null;
                    }

                    output.Add((byte)(0x28 | (src[r.Position] & 0x07)));
                    output.AddRange(src.Slice(r.Position + 1, bits.TotalLength - 1));
                    r.Position += bits.TotalLength;
                    if (!r.NextIsClosing(2))
                    {
                        return null;
                    }

                    r.Position++;
                }
                else if (r.NextIsContext(2))
                {
                    Copy(src, r, r.PeekTag().TotalLength, output);
                }
            }

            output.AddRange(src[r.Position..]);
            return [.. output];
        }
        catch (BacnetDecodeException)
        {
            return null;
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    private static void Copy(ReadOnlySpan<byte> src, BacnetReader r, int length, List<byte> output)
    {
        output.AddRange(src.Slice(r.Position, length));
        r.Position += length;
    }

    /// <summary>Copy an opening tag, everything inside it and its closing tag.</summary>
    private static void CopyConstructed(ReadOnlySpan<byte> src, BacnetReader r, List<byte> output)
    {
        var depth = 0;
        do
        {
            var t = r.PeekTag();
            depth += t.Kind switch { TagKind.Opening => 1, TagKind.Closing => -1, _ => 0 };
            Copy(src, r, t.TotalLength, output);
        }
        while (depth > 0);
    }
}
