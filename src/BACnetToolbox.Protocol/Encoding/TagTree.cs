namespace BACnetToolbox.Protocol.Encoding;

/// <summary>One node of a schema-free decode: a tag with its offset, its value and any children.</summary>
public sealed record TagNode(int Offset, int Length, Tag Tag, BacnetValue? Value, IReadOnlyList<TagNode> Children, string? Error = null)
{
    public override string ToString() => Error is not null ? $"@{Offset} ERROR {Error}" : $"@{Offset} {Tag} {Value}";
}

/// <summary>
/// Decodes any tagged byte sequence (a service body, a property value, pasted hex) into a tree
/// without knowing the production. It never throws. Where the data breaks, it adds an error node
/// with the offset and keeps everything decoded before that point. This is the analyzer's fallback view.
/// </summary>
public static class TagTree
{
    public sealed record Result(IReadOnlyList<TagNode> Nodes, IReadOnlyList<DecodeError> Errors)
    {
        public bool Success => Errors.Count == 0;
    }

    public static Result Decode(ReadOnlyMemory<byte> data, int baseOffset = 0)
    {
        var errors = new List<DecodeError>();
        var r = new BacnetReader(data, baseOffset);
        var nodes = ReadLevel(r, null, errors);
        return new Result(nodes, errors);
    }

    private static List<TagNode> ReadLevel(BacnetReader r, byte? closing, List<DecodeError> errors)
    {
        var nodes = new List<TagNode>();
        while (!r.EndOfData)
        {
            var start = r.AbsolutePosition;
            Tag tag;
            try
            {
                tag = r.PeekTag();
            }
            catch (BacnetDecodeException ex)
            {
                Fail(ex);
                return nodes;
            }

            if (tag.Kind == TagKind.Closing)
            {
                if (tag.Number == closing)
                {
                    return nodes;
                }

                Fail(new BacnetDecodeException(start, closing is null ? $"unexpected {tag}" : $"{tag} where close[{closing}] was expected"));
                return nodes;
            }

            if (tag.Kind == TagKind.Opening)
            {
                r.ReadTag();
                var children = ReadLevel(r, tag.Number, errors);
                if (errors.Count > 0)
                {
                    nodes.Add(new TagNode(start, r.AbsolutePosition - start, tag, null, children));
                    return nodes;
                }

                if (r.EndOfData)
                {
                    Fail(new BacnetDecodeException(r.AbsolutePosition, $"missing close[{tag.Number}]"));
                    nodes.Add(new TagNode(start, r.AbsolutePosition - start, tag, null, children));
                    return nodes;
                }

                r.ReadTag();
                nodes.Add(new TagNode(start, r.AbsolutePosition - start, tag, null, children));
                continue;
            }

            try
            {
                var value = r.ReadAnyValue();
                nodes.Add(new TagNode(start, r.AbsolutePosition - start, tag, value, []));
            }
            catch (BacnetDecodeException ex)
            {
                Fail(ex);
                return nodes;
            }
        }

        return nodes;

        void Fail(BacnetDecodeException ex)
        {
            errors.Add(new DecodeError(ex.Offset, ex.Reason));
            nodes.Add(new TagNode(ex.Offset, 0, default, null, [], ex.Reason));
        }
    }
}
