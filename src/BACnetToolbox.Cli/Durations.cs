using System.CommandLine;
using System.CommandLine.Parsing;
using BACnetToolbox.Engine.Testing;

namespace BACnetToolbox.Cli;

/// <summary>
/// The one way every command takes a length of time: <c>--duration</c> / <c>-d</c>, also spelled <c>--seconds</c> /
/// <c>-s</c>, in seconds or with a unit (90s, 5m, 2h, 500ms).
/// </summary>
internal static class Durations
{
    private const string Units = "Seconds, or with a unit: 90s, 5m, 2h.";

    /// <summary>How long a listening command runs; none means until Ctrl+C.</summary>
    public static Option<double?> Until(string description = "Stop after this long (default: until Ctrl+C).") =>
        new("--duration", "-d", "--seconds", "-s") { Description = $"{description} {Units}", CustomParser = r => Parse(r) };

    /// <summary>A length with a default, in seconds.</summary>
    public static Option<double> Length(string description, double defaultSeconds) =>
        new("--duration", "-d", "--seconds", "-s") { Description = $"{description} {Units}", DefaultValueFactory = _ => defaultSeconds, CustomParser = r => Parse(r) ?? defaultSeconds };

    private static double? Parse(ArgumentResult result)
    {
        var text = result.Tokens.Count == 1 ? result.Tokens[0].Value : "";
        try
        {
            var seconds = SequenceRunner.Duration(text).TotalSeconds;
            if (seconds > 0)
            {
                return seconds;
            }
        }
        catch (FormatException)
        {
        }
        catch (OverflowException)
        {
        }

        result.AddError($"'{text}' is not a length of time. {Units}");
        return null;
    }
}
