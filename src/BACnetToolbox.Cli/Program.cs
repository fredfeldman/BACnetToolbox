using System.Globalization;
using BACnetToolbox.Cli;

// Arrows, dashes and Ω in reports need UTF-8 on Windows consoles.
Console.OutputEncoding = System.Text.Encoding.UTF8;
// Output is read by scripts and pasted into reports: 21.5 everywhere, never 21,5 on a German or French PC.
CultureInfo.DefaultThreadCurrentCulture = CultureInfo.InvariantCulture;
CultureInfo.DefaultThreadCurrentUICulture = CultureInfo.InvariantCulture;
CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
CultureInfo.CurrentUICulture = CultureInfo.InvariantCulture;
// Ctrl+C cancels the command, and the process waits this long for it to clean up (e.g. 'alarms listen --enrol'
// taking this PC off the Recipient_List again). The library default of 2 s is shorter than a slow device's reply.
// Errors from any command (the quick ones that do not go through Commands.RunAsync too) become one message and
// an exit code, not a stack trace and exit code 1, which 'diff', 'test' and 'calc' use for "differs" / "failed".
try
{
    var parsed = Commands.Build().Parse(args);
    if (parsed.Errors.Count > 0 && !args.Contains("--help") && !args.Contains("-h") && !args.Contains("-?"))
    {
        // A mistyped option: the error and where to look, rather than the whole help text, with the usage exit code.
        foreach (var error in parsed.Errors)
        {
            Console.Error.WriteLine(error.Message);
        }

        var path = new List<string>();
        for (var r = parsed.CommandResult; r is not null; r = r.Parent as System.CommandLine.Parsing.CommandResult)
        {
            path.Insert(0, r.Command.Name);
        }

        Console.Error.WriteLine($"See '{string.Join(" ", path)} --help'.");
        return Commands.UsageError;
    }

    return await parsed.InvokeAsync(new System.CommandLine.InvocationConfiguration
    {
        ProcessTerminationTimeout = TimeSpan.FromSeconds(15),
        EnableDefaultExceptionHandler = false,
    });
}
catch (Exception ex)
{
    return Commands.Fail(ex);
}
