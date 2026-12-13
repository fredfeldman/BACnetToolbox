using System.Globalization;
using System.Text;
using BACnetToolbox.Engine.Mstp;

namespace BACnetToolbox.Engine.Tools;

/// <summary>What to estimate an MS/TP bus for.</summary>
/// <param name="BaudRate">9600, 19200, 38400, 57600, 76800 or 115200.</param>
/// <param name="Masters">Master stations on the trunk.</param>
/// <param name="MaxMaster">Max_Master of the stations (127 by default): the highest address they poll.</param>
/// <param name="ReplyGapMs">
/// How long a station typically waits after a frame before sending its own (its turnaround). The standard's
/// minimum is 40 bit times; real controllers take 1–5 ms. Values under the minimum count as the minimum.
/// </param>
/// <param name="DataFramesPerLoop">Data frames sent per token loop, all stations together (0 = idle bus).</param>
/// <param name="DataLength">Average NPDU length of those frames in octets (at most 501).</param>
/// <param name="Npoll">Tokens between polls for a new master (50 in the standard).</param>
public sealed record MstpTimingInput(
    int BaudRate = 38400,
    int Masters = 10,
    int MaxMaster = 127,
    double ReplyGapMs = 2,
    int DataFramesPerLoop = 0,
    int DataLength = 50,
    int Npoll = 50);

/// <summary>The estimate, all times in milliseconds.</summary>
public sealed record MstpTimingResult(
    MstpTimingInput Input,
    double BitTimeUs,
    double OctetTimeMs,
    double TurnaroundMs,
    double FrameAbortMs,
    double TokenFrameMs,
    double DataFrameMs,
    double MaxDataFrameMs,
    double GapMs,
    double TokenOnlyLoopMs,
    double PollCostPerLoopMs,
    double DataCostPerLoopMs,
    double LoopMs,
    double TokensPerSecond,
    double BusyPercent,
    double NewStationWorstSeconds,
    IReadOnlyList<string> Warnings)
{
    public string Text { get; init; } = "";
}

/// <summary>
/// MS/TP timing calculator [135 §9.2, §9.5, PLAN §3.10]: bit time, Tturnaround, frame durations and an
/// estimate of the token loop for N masters at a baud rate. Frames are 10 bit times per octet (start, 8 data,
/// stop). The loop estimate is a model, not a measurement: compare it with the analyzer's measured loop.
/// </summary>
public static class MstpTimingCalculator
{
    public static readonly int[] StandardBaudRates = [9600, 19200, 38400, 57600, 76800, 115200];

    private const int HeaderOctets = 8; // 55 FF type dst src len len crc
    private const int DataCrcOctets = 2;
    private const int MaxDataLength = 501;
    private const int FrameAbortBits = 60;
    private const double TslotMs = 10;
    private const double TreplyTimeoutMs = 255;

    public static MstpTimingResult Calculate(MstpTimingInput input)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (input.BaudRate <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(input), "The baud rate must be positive.");
        }

        if (input.Masters is < 1 or > 128)
        {
            throw new ArgumentOutOfRangeException(nameof(input), "Masters must be 1–128.");
        }

        if (input.MaxMaster is < 0 or > 127)
        {
            throw new ArgumentOutOfRangeException(nameof(input), "Max_Master must be 0–127.");
        }

        if (input.DataLength is < 0 or > MaxDataLength || input.DataFramesPerLoop < 0 || input.Npoll < 1 || input.ReplyGapMs < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(input), "Data length 0–501, data frames ≥ 0, Npoll ≥ 1, gap ≥ 0.");
        }

        var warnings = new List<string>();
        var bitMs = 1000.0 / input.BaudRate;
        var octetMs = 10 * bitMs;
        var turnaroundMs = MstpTiming.TturnaroundBits * bitMs;
        var frameAbortMs = FrameAbortBits * bitMs;
        var tokenMs = HeaderOctets * octetMs;
        var dataMs = (HeaderOctets + input.DataLength + (input.DataLength > 0 ? DataCrcOctets : 0)) * octetMs;
        var maxDataMs = (HeaderOctets + MaxDataLength + DataCrcOctets) * octetMs;
        var gapMs = Math.Max(input.ReplyGapMs, turnaroundMs);

        var tokenLoop = input.Masters * (tokenMs + gapMs);

        // Every Npoll tokens a master polls the next address after itself; if nobody is there it waits
        // Tusage_timeout for a reply. Only addresses up to Max_Master that are not in use are empty.
        var empty = Math.Max(0, input.MaxMaster + 1 - input.Masters);
        var pollCost = empty > 0 ? input.Masters / (double)input.Npoll * (tokenMs + MstpTiming.TusageTimeoutMs) : 0;
        var dataCost = input.DataFramesPerLoop * (dataMs + gapMs);
        var loop = tokenLoop + pollCost + dataCost;
        var busy = loop > 0 ? 100.0 * (input.Masters * tokenMs + (pollCost > 0 ? input.Masters / (double)input.Npoll * tokenMs : 0) + input.DataFramesPerLoop * dataMs) / loop : 0;

        // A new station at the far end of the largest gap is found after its predecessor has polled every
        // empty address before it, one per Npoll tokens. With the masters packed together, that gap is all of them.
        var newStationWorst = empty * input.Npoll * loop / 1000.0;

        if (!MstpTimingCalculator.StandardBaudRates.Contains(input.BaudRate))
        {
            warnings.Add(string.Create(CultureInfo.InvariantCulture, $"{input.BaudRate} baud is not one of the standard MS/TP rates (9600, 19200, 38400, 57600, 76800, 115200)."));
        }

        if (input.ReplyGapMs < turnaroundMs)
        {
            warnings.Add(string.Create(CultureInfo.InvariantCulture, $"A gap of {input.ReplyGapMs:0.###} ms is under Tturnaround ({turnaroundMs:0.###} ms, 40 bit times); the minimum is used."));
        }

        if (gapMs > TslotMs)
        {
            warnings.Add(string.Create(CultureInfo.InvariantCulture, $"A {gapMs:0.#} ms gap is longer than Tslot (10 ms): a station this slow to pass the token can be taken for lost when it is polled, and a token-passer may retry."));
        }

        if (input.Masters > 32)
        {
            warnings.Add("More than 32 unit loads needs ¼- or ⅛-unit-load transceivers or a repeater [TIA-485]; check the transceivers' ratings.");
        }

        if (input.MaxMaster < input.Masters - 1)
        {
            warnings.Add("Max_Master is lower than the masters need: stations above Max_Master are never polled and cannot join.");
        }

        if (loop > MstpTiming.TnoTokenMs)
        {
            warnings.Add(string.Create(CultureInfo.InvariantCulture, $"The token loop ({loop:0} ms) is longer than Tno_token (500 ms); that alone does not lose the token, but each station waits that long between turns, so replies to other networks may time out."));
        }

        if (busy > 70)
        {
            warnings.Add(string.Create(CultureInfo.InvariantCulture, $"The bus is busy {busy:0}% of the time: little room for bursts (trend uploads, COV storms)."));
        }

        var r = new MstpTimingResult(input, bitMs * 1000, octetMs, turnaroundMs, frameAbortMs, tokenMs, dataMs, maxDataMs, gapMs,
            tokenLoop, pollCost, dataCost, loop, loop > 0 ? 1000.0 / loop * input.Masters : 0, busy, newStationWorst, warnings);
        return r with { Text = Describe(r) };
    }

    private static string Describe(MstpTimingResult r)
    {
        var inv = CultureInfo.InvariantCulture;
        var i = r.Input;
        var sb = new StringBuilder();
        sb.AppendLine(inv, $"{i.BaudRate} baud, {i.Masters} masters, Max_Master {i.MaxMaster}, gap {r.GapMs:0.###} ms, {i.DataFramesPerLoop} data frames of {i.DataLength} octets per loop, Npoll {i.Npoll}");
        sb.AppendLine();
        sb.AppendLine("Line");
        sb.AppendLine(inv, $"  Bit time                {r.BitTimeUs,10:0.###} µs");
        sb.AppendLine(inv, $"  Octet (10 bits)         {r.OctetTimeMs,10:0.###} ms");
        sb.AppendLine(inv, $"  Tturnaround (40 bits)   {r.TurnaroundMs,10:0.###} ms   minimum quiet time before a station sends after receiving");
        sb.AppendLine(inv, $"  Tframe_abort (60 bits)  {r.FrameAbortMs,10:0.###} ms   a gap this long inside a frame aborts it");
        sb.AppendLine();
        sb.AppendLine("Frames");
        sb.AppendLine(inv, $"  Token / Poll-For-Master {r.TokenFrameMs,10:0.###} ms   (8 octets)");
        sb.AppendLine(inv, $"  Data frame, {i.DataLength,3} octets  {r.DataFrameMs,10:0.###} ms   ({8 + i.DataLength + (i.DataLength > 0 ? 2 : 0)} octets)");
        sb.AppendLine(inv, $"  Largest data frame      {r.MaxDataFrameMs,10:0.###} ms   (501 octets of data, 511 on the wire)");
        sb.AppendLine();
        sb.AppendLine("Token loop (estimate)");
        sb.AppendLine(inv, $"  Tokens only             {r.TokenOnlyLoopMs,10:0.##} ms");
        sb.AppendLine(inv, $"  + polls for masters     {r.PollCostPerLoopMs,10:0.##} ms   average: each master polls one empty address every {i.Npoll} tokens and waits Tusage_timeout (20 ms)");
        sb.AppendLine(inv, $"  + data                  {r.DataCostPerLoopMs,10:0.##} ms");
        sb.AppendLine(inv, $"  = loop                  {r.LoopMs,10:0.##} ms   each station gets the token {1000 / Math.Max(r.LoopMs, 1e-9):0.#} times a second");
        sb.AppendLine(inv, $"  Bus busy                {r.BusyPercent,10:0.#} %");
        var found = r.NewStationWorstSeconds >= 120 ? string.Create(inv, $"{r.NewStationWorstSeconds / 60,10:0.#} min") : string.Create(inv, $"{r.NewStationWorstSeconds,10:0.#} s");
        sb.AppendLine(inv, $"  New station found after {found} at worst (at the far end of the largest address gap; lower Max_Master to shorten it)");
        sb.AppendLine();
        sb.AppendLine("Limits from the standard [135 §9.5]");
        sb.AppendLine(inv, $"  Tusage_timeout  20 ms (a station must start using the token within this; the analyzer flags slower ones)");
        sb.AppendLine(inv, $"  Treply_delay   250 ms (most a station may take to answer Data-Expecting-Reply)");
        sb.AppendLine(inv, $"  Treply_timeout {TreplyTimeoutMs:0} ms (how long the sender waits for that answer)");
        sb.AppendLine(inv, $"  Tslot           {TslotMs:0} ms (per address, when a station claims the token after Tno_token)");
        sb.AppendLine(inv, $"  Tno_token      500 ms (silence after which the token is taken as lost)");
        if (r.Warnings.Count > 0)
        {
            sb.AppendLine();
            foreach (var w in r.Warnings)
            {
                sb.AppendLine(inv, $"WARN: {w}");
            }
        }

        return sb.ToString();
    }
}
