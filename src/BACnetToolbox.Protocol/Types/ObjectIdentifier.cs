namespace BACnetToolbox.Protocol;

/// <summary>BACnetObjectIdentifier: 10-bit object type, 22-bit instance number [135 §20.2.14].</summary>
public readonly record struct ObjectIdentifier
{
    /// <summary>Largest instance number. 4194303 also means "uninitialized / wildcard" for Device instances.</summary>
    public const uint MaxInstance = 0x3FFFFF;

    /// <summary>Largest object type number (types 128–1023 are proprietary).</summary>
    public const ushort MaxType = 0x3FF;

    public ObjectIdentifier(ObjectType type, uint instance)
    {
        if ((ushort)type > MaxType)
        {
            throw new ArgumentOutOfRangeException(nameof(type), type, "Object type must be 0–1023.");
        }

        if (instance > MaxInstance)
        {
            throw new ArgumentOutOfRangeException(nameof(instance), instance, "Instance must be 0–4194303.");
        }

        Type = type;
        Instance = instance;
    }

    public ObjectType Type { get; }

    public uint Instance { get; }

    /// <summary>The 32-bit encoded form.</summary>
    public uint Raw => ((uint)Type << 22) | Instance;

    public static ObjectIdentifier FromRaw(uint raw) => new((ObjectType)(raw >> 22), raw & MaxInstance);

    public override string ToString() => $"{BacnetNames.Of(Type)},{Instance}";
}
