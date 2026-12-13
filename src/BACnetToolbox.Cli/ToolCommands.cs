using System.CommandLine;
using BACnetToolbox.Engine.Tools;

namespace BACnetToolbox.Cli;

/// <summary>Calculators [PLAN §3.10] and the field troubleshooting guides [PLAN §3.12]. Nothing here touches a network.</summary>
internal static class ToolCommands
{
    public static IEnumerable<Command> Build()
    {
        yield return Calc();
        yield return Guide();
    }

    private static int Print(CalcResult r)
    {
        Console.Out.Write(r.Text.EndsWith('\n') ? r.Text : r.Text + Environment.NewLine);
        return r.Ok ? Commands.Ok : Commands.DeviceError;
    }

    private static Command HexCommand(string name, string description, string hexHelp, Func<string, CalcResult> run)
    {
        var hex = new Argument<string[]>("hex") { Description = hexHelp };
        var cmd = new Command(name, description) { hex };
        cmd.SetAction(p => Print(run(string.Join(" ", p.GetValue(hex)!))));
        return cmd;
    }

    private static Command TextCommand(string name, string description, string argHelp, Func<string, CalcResult> run)
    {
        var text = new Argument<string[]>("value") { Description = argHelp };
        var cmd = new Command(name, description) { text };
        cmd.SetAction(p => Print(run(string.Join(" ", p.GetValue(text)!))));
        return cmd;
    }

    private static Command Calc()
    {
        var cmd = new Command("calc", "Calculators: MS/TP CRCs and COBS, BACnet tags, object identifiers, dates and times, and MS/TP timing. Exit code 1 when a checked value is wrong.")
        {
            HexCommand("header-crc", "MS/TP header CRC-8: 5 header octets give the CRC to send; 6 check it. A leading 55 FF is skipped.",
                "Frame type, destination, source, length MSB, length LSB [, CRC], e.g. 00 10 05 00 00.", Calculators.HeaderCrc),
            HexCommand("data-crc", "MS/TP data CRC-16 and CRC-32K over the data octets, in the order they are sent.",
                "The data (NPDU) octets.", Calculators.DataCrc),
            HexCommand("frame", "Check a whole MS/TP frame: header CRC, length, data CRC-16 or COBS and CRC-32K. Wrong checksums are shown with the right ones.",
                "The frame from 55 FF on.", Calculators.CheckFrame),
            HexCommand("cobs-encode", "Encode data with MS/TP COBS (XOR 0x55), as extended frames carry it.", "The data octets.", h => Calculators.Cobs(h, encode: true)),
            HexCommand("cobs-decode", "Decode MS/TP COBS data.", "The encoded octets.", h => Calculators.Cobs(h, encode: false)),
            TagEncode(),
            HexCommand("tag-decode", "Decode tagged octets without knowing the service: every tag, its offset and its value.",
                "Tagged octets, e.g. 2E 44 42 28 00 00 2F.", Calculators.DecodeTags),
            TextCommand("objectid", "Object identifier both ways: av:3 or analog-value:3 → 0x00800003; 0x00800003 or 8388611 → analog-value:3.",
                "An object (av:3, 2:3) or its 32-bit value (0x00800003, 8388611).", Calculators.ObjectId),
            TextCommand("date", "BACnet date both ways, with wildcards: 2026-12-07, 2026-12-07/1, *-*-last/*, *-even-*/sat, or 4 octets in hex.",
                "A date, or its 4 octets.", Calculators.Date),
            TextCommand("time", "BACnet time both ways: 14:30, 14:30:05.50, *:00:00.00, or 4 octets in hex.", "A time, or its 4 octets.", Calculators.Time),
            Timing(),
        };
        return cmd;
    }

    private static Command TagEncode()
    {
        var type = new Argument<string>("type") { Description = $"Value type: {string.Join(", ", Calculators.TagTypes)}." };
        var value = new Argument<string[]>("value") { Description = "The value, e.g. 21.5, true, av:1, 2026-12-07/1, 14:30, 1011, 0A0B." };
        var context = new Option<int?>("--context", "-c") { Description = "Encode as context tag N instead of an application tag." };
        var cmd = new Command("tag", "Encode one value as a BACnet application tag (or context tag with --context).") { type, value, context };
        cmd.SetAction(p => Print(Calculators.EncodeTag(p.GetValue(type)!, string.Join(" ", p.GetValue(value)!), p.GetValue(context))));
        return cmd;
    }

    private static Command Timing()
    {
        var d = new MstpTimingInput();
        var baud = new Option<int>("--baud", "-b") { Description = "Baud rate.", DefaultValueFactory = _ => d.BaudRate };
        var masters = new Option<int>("--masters", "-n") { Description = "Master stations on the trunk.", DefaultValueFactory = _ => d.Masters };
        var maxMaster = new Option<int>("--max-master") { Description = "Max_Master of the stations.", DefaultValueFactory = _ => d.MaxMaster };
        var gap = new Option<double>("--gap") { Description = "Typical ms a station takes to send after a frame (real controllers: 1–5 ms; never less than 40 bit times).", DefaultValueFactory = _ => d.ReplyGapMs };
        var frames = new Option<int>("--data-frames") { Description = "Data frames per token loop, all stations together.", DefaultValueFactory = _ => d.DataFramesPerLoop };
        var length = new Option<int>("--data-length") { Description = "Average data (NPDU) length in octets, at most 501.", DefaultValueFactory = _ => d.DataLength };
        var npoll = new Option<int>("--npoll") { Description = "Tokens between polls for a new master.", DefaultValueFactory = _ => d.Npoll };
        var cmd = new Command("timing", "MS/TP timing: bit time, Tturnaround, frame durations, and the expected token loop for N masters at a baud rate.")
        {
            baud, masters, maxMaster, gap, frames, length, npoll,
        };
        cmd.SetAction(p =>
        {
            try
            {
                var r = MstpTimingCalculator.Calculate(new MstpTimingInput(p.GetValue(baud), p.GetValue(masters), p.GetValue(maxMaster),
                    p.GetValue(gap), p.GetValue(frames), p.GetValue(length), p.GetValue(npoll)));
                Console.Out.Write(r.Text);
                return Commands.Ok;
            }
            catch (ArgumentOutOfRangeException ex)
            {
                Console.Error.WriteLine(ex.Message.Split(" (Parameter", 2)[0]);
                return Commands.UsageError;
            }
        });
        return cmd;
    }

    private static Command Guide()
    {
        var topic = new Argument<string>("topic") { Description = "wiring (MS/TP wiring checklist) or symptoms (symptom → cause → how to confirm).", DefaultValueFactory = _ => "symptoms" };
        topic.AcceptOnlyFromAmong("wiring", "symptoms");
        var area = new Option<string?>("--area") { Description = "Only symptoms of this area: MS/TP, BACnet/IP, BACnet/SC or Both." };
        var cmd = new Command("guide", "Field troubleshooting guides: the MS/TP wiring checklist, and symptoms with their likely causes and the feature that confirms each.") { topic, area };
        cmd.SetAction(p =>
        {
            var o = Console.Out;
            if (p.GetValue(topic) == "wiring")
            {
                o.WriteLine("MS/TP wiring checklist");
                o.WriteLine();
                var n = 1;
                foreach (var c in FieldGuides.MstpWiring)
                {
                    o.WriteLine($"{n++,2}. {c.Title}  [{c.Reference}]");
                    o.WriteLine($"    {c.Detail}");
                    o.WriteLine($"    Check: {c.HowToCheck}");
                    o.WriteLine();
                }

                return Commands.Ok;
            }

            var filter = p.GetValue(area);
            var list = FieldGuides.Symptoms.Where(s => filter is null || s.Area.Equals(filter, StringComparison.OrdinalIgnoreCase)).ToList();
            if (list.Count == 0)
            {
                Console.Error.WriteLine($"No symptoms for area '{filter}'. Areas: {string.Join(", ", FieldGuides.Symptoms.Select(s => s.Area).Distinct())}.");
                return Commands.UsageError;
            }

            foreach (var s in list)
            {
                o.WriteLine($"[{s.Area}] {s.Symptom}");
                o.WriteLine("  Likely causes:");
                foreach (var c in s.Causes)
                {
                    o.WriteLine($"    - {c}");
                }

                o.WriteLine("  Confirm with:");
                foreach (var c in s.Confirm)
                {
                    o.WriteLine($"    - {c}");
                }

                o.WriteLine();
            }

            return Commands.Ok;
        });
        return cmd;
    }
}
