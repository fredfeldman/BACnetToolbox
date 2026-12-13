using System.Globalization;
using BACnetToolbox.Engine.Tools;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BACnetToolbox.App.ViewModels;

/// <summary>One calculator in the list: what it takes, an example, and the function that answers.</summary>
public sealed record CalculatorKind(string Name, string Help, string Example, bool IsHex, Func<string, CalcResult> Run)
{
    public override string ToString() => Name;
}

/// <summary>A symptom as the guide list shows it.</summary>
public sealed record SymptomRow(string Area, string Symptom, string Causes, string Confirm);

/// <summary>
/// The tools tab [PLAN §3.10, §3.12]: calculators (MS/TP CRCs and COBS, tags, object identifiers, dates and
/// times), the MS/TP timing calculator, the wiring checklist and the symptom guide. Nothing here touches a network.
/// </summary>
public sealed partial class ToolsViewModel : ObservableObject
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
    private readonly MainViewModel _main;

    public ToolsViewModel(MainViewModel main)
    {
        _main = main;
        Calculators =
        [
            new("Check an MS/TP frame", "A whole frame from 55 FF on: header CRC, length, data CRC-16, or COBS and CRC-32K for extended frames. Wrong checksums are shown with the right ones.",
                "55 FF 05 0A 03 00 0D 66 01 04 00 05 01 0C 0C 00 80 00 03 19 55 1E B6", true, Engine.Tools.Calculators.CheckFrame),
            new("MS/TP header CRC-8", "Five header octets (frame type, destination, source, length MSB, length LSB) give the CRC to send; six check it. A leading 55 FF is skipped.",
                "00 10 05 00 00", true, Engine.Tools.Calculators.HeaderCrc),
            new("MS/TP data CRC-16 / CRC-32K", "The data (NPDU) octets: the CRC-16 of frame types 0–31 and the CRC-32K, in the order they are sent.",
                "01 22 30", true, Engine.Tools.Calculators.DataCrc),
            new("COBS encode (MS/TP)", "Data octets to the COBS form extended frames carry (every octet XOR 0x55).",
                "01 00 02", true, h => Engine.Tools.Calculators.Cobs(h, encode: true)),
            new("COBS decode (MS/TP)", "COBS-encoded octets back to the data.", "57 54 57 57", true, h => Engine.Tools.Calculators.Cobs(h, encode: false)),
            new("Encode a tag", "A value of the type chosen below, as an application tag, or as a context tag if a number is given.",
                "21.5", false, EncodeTag),
            new("Decode tags", "Tagged octets without knowing the service: each tag, its offset and its value. Context tags show what their content would be as the common types.",
                "0C 00 80 00 03 19 55 3E 44 41 AC 00 00 3F", true, Engine.Tools.Calculators.DecodeTags),
            new("Object identifier", "Both ways: av:3, analog-value:3 or 2:3 give the 32-bit value; 0x00800003 or 8388611 give the object.",
                "av:3", false, Engine.Tools.Calculators.ObjectId),
            new("Date", "Both ways, with wildcards: 2026-12-07, 2026-12-07/1, *-*-last/*, *-even-*/sat, or the 4 octets in hex.",
                "*-*-last/*", false, Engine.Tools.Calculators.Date),
            new("Time", "Both ways: 14:30, 14:30:05.50, *:00:00.00, or the 4 octets in hex.", "*:30:00.00", false, Engine.Tools.Calculators.Time),
        ];
        Wiring = FieldGuides.MstpWiring;
        Areas = ["All", .. FieldGuides.Symptoms.Select(s => s.Area).Distinct()];
        Calculator = Calculators[0];
        RecalculateTiming();
        FilterSymptoms();
    }

    // ---- calculators ---------------------------------------------------------------------------

    public IReadOnlyList<CalculatorKind> Calculators { get; }

    public IReadOnlyList<string> TagTypes { get; } = Engine.Tools.Calculators.TagTypes;

    [ObservableProperty]
    private CalculatorKind _calculator = null!;

    [ObservableProperty]
    private string _calcInput = "";

    [ObservableProperty]
    private string _tagType = "real";

    [ObservableProperty]
    private string _contextTag = "";

    [ObservableProperty]
    private string _calcOutput = "";

    [ObservableProperty]
    private bool _calcOk = true;

    public bool IsTagEncoder => Calculator.Name == "Encode a tag";

    public bool CanOpenInDecoder => Calculator.Name.StartsWith("Check an MS/TP", StringComparison.Ordinal);

    partial void OnCalculatorChanged(CalculatorKind value)
    {
        OnPropertyChanged(nameof(IsTagEncoder));
        OnPropertyChanged(nameof(CanOpenInDecoder));
        CalcInput = value.Example;
        Calculate();
    }

    partial void OnCalcInputChanged(string value) => Calculate();

    partial void OnTagTypeChanged(string value) => Calculate();

    partial void OnContextTagChanged(string value) => Calculate();

    private CalcResult EncodeTag(string value)
    {
        int? context = null;
        if (!string.IsNullOrWhiteSpace(ContextTag))
        {
            if (!int.TryParse(ContextTag.Trim(), NumberStyles.None, Inv, out var n))
            {
                return CalcResult.Bad("The context tag is a number 0–254, or empty for an application tag.");
            }

            context = n;
        }

        return Engine.Tools.Calculators.EncodeTag(TagType, value, context);
    }

    private void Calculate()
    {
        if (string.IsNullOrWhiteSpace(CalcInput))
        {
            CalcOutput = "";
            CalcOk = true;
            return;
        }

        var r = Calculator.Run(CalcInput);
        CalcOutput = r.Text.TrimEnd();
        CalcOk = r.Ok;
    }

    [RelayCommand]
    private void Example() => CalcInput = Calculator.Example;

    [RelayCommand]
    private void OpenInDecoder()
    {
        _main.Decoder.Hex = CalcInput;
        _main.Decoder.DecodeCommand.Execute(null);
        _main.SelectedTab = 4;
    }

    // ---- MS/TP timing --------------------------------------------------------------------------

    public IReadOnlyList<int> BaudRates { get; } = MstpTimingCalculator.StandardBaudRates;

    [ObservableProperty]
    private string _baudText = "38400";

    [ObservableProperty]
    private string _mastersText = "10";

    [ObservableProperty]
    private string _maxMasterText = "127";

    [ObservableProperty]
    private string _gapText = "2";

    [ObservableProperty]
    private string _dataFramesText = "0";

    [ObservableProperty]
    private string _dataLengthText = "50";

    [ObservableProperty]
    private string _npollText = "50";

    [ObservableProperty]
    private string _timingOutput = "";

    [ObservableProperty]
    private bool _timingOk = true;

    partial void OnBaudTextChanged(string value) => RecalculateTiming();

    partial void OnMastersTextChanged(string value) => RecalculateTiming();

    partial void OnMaxMasterTextChanged(string value) => RecalculateTiming();

    partial void OnGapTextChanged(string value) => RecalculateTiming();

    partial void OnDataFramesTextChanged(string value) => RecalculateTiming();

    partial void OnDataLengthTextChanged(string value) => RecalculateTiming();

    partial void OnNpollTextChanged(string value) => RecalculateTiming();

    private void RecalculateTiming()
    {
        static bool I(string s, out int v) => int.TryParse(s.Trim(), NumberStyles.None, Inv, out v);
        if (!I(BaudText, out var baud) || !I(MastersText, out var masters) || !I(MaxMasterText, out var maxMaster)
            || !double.TryParse(GapText.Trim(), NumberStyles.Float, Inv, out var gap) || !I(DataFramesText, out var frames)
            || !I(DataLengthText, out var length) || !I(NpollText, out var npoll))
        {
            TimingOutput = "Every field needs a number (the gap may have decimals, with a point).";
            TimingOk = false;
            return;
        }

        try
        {
            TimingOutput = MstpTimingCalculator.Calculate(new MstpTimingInput(baud, masters, maxMaster, gap, frames, length, npoll)).Text.TrimEnd();
            TimingOk = true;
        }
        catch (ArgumentOutOfRangeException ex)
        {
            TimingOutput = ex.Message.Split(" (Parameter", 2)[0];
            TimingOk = false;
        }
    }

    // ---- guides --------------------------------------------------------------------------------

    public IReadOnlyList<GuideCheck> Wiring { get; }

    public IReadOnlyList<string> Areas { get; }

    [ObservableProperty]
    private string _area = "All";

    [ObservableProperty]
    private IReadOnlyList<SymptomRow> _symptoms = [];

    partial void OnAreaChanged(string value) => FilterSymptoms();

    private void FilterSymptoms() => Symptoms = FieldGuides.Symptoms
        .Where(s => Area == "All" || s.Area == Area)
        .Select(s => new SymptomRow(s.Area, s.Symptom,
            string.Join(Environment.NewLine, s.Causes.Select(c => "• " + c)),
            string.Join(Environment.NewLine, s.Confirm.Select(c => "• " + c))))
        .ToList();
}
