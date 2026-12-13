using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;

namespace BACnetToolbox.Integration.Tests;

/// <summary>The value type inferred for a write when no --type is given.</summary>
public sealed class ValueParseTests
{
    private static readonly ObjectIdentifier Av1 = new(ObjectType.AnalogValue, 1);

    [Theory]
    [InlineData(PropertyIdentifier.HighLimit, "35")]
    [InlineData(PropertyIdentifier.LowLimit, "-5")]
    [InlineData(PropertyIdentifier.Deadband, "1")]
    [InlineData(PropertyIdentifier.CovIncrement, "2")]
    [InlineData(PropertyIdentifier.PresentValue, "21")]
    public void Real_properties_get_a_real_from_a_whole_number(PropertyIdentifier property, string text) =>
        Assert.IsType<BacnetValue.RealValue>(BacnetParse.ParseValue(text, null, Av1, property));

    [Fact]
    public void Other_numbers_keep_their_inferred_type()
    {
        Assert.IsType<BacnetValue.UnsignedValue>(BacnetParse.ParseValue("5", null, Av1, PropertyIdentifier.TimeDelay));
        Assert.IsType<BacnetValue.SignedValue>(BacnetParse.ParseValue("-5", null, Av1, PropertyIdentifier.UtcOffset));
        Assert.IsType<BacnetValue.UnsignedValue>(BacnetParse.ParseValue("35", null, new ObjectIdentifier(ObjectType.PositiveIntegerValue, 1), PropertyIdentifier.HighLimit));
        Assert.IsType<BacnetValue.BooleanValue>(BacnetParse.ParseValue("true", null, Av1, PropertyIdentifier.OutOfService));
    }
}
