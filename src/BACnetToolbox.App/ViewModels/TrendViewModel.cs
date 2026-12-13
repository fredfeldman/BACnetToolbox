using System.Collections.ObjectModel;
using System.IO;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Project.Export;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BACnetToolbox.App.ViewModels;

/// <summary>A Log_Buffer record as shown in the grid.</summary>
public sealed record TrendRow(string Timestamp, string Sequence, string Kind, string Value, string Flags);

/// <summary>Trend Log download (ReadRange), table, chart and CSV export.</summary>
public sealed partial class TrendViewModel(MainViewModel main) : ObservableObject
{
    private ObjectNode? _node;
    private IReadOnlyList<TrendRecord> _records = [];

    /// <summary>The log the records shown came from (export names the file after it).</summary>
    private ObjectNode? _recordsOf;

    public ObservableCollection<TrendRow> Rows { get; } = [];

    /// <summary>Raised after a download with the numeric points (time, value) for the chart.</summary>
    public event Action<IReadOnlyList<(DateTime Time, double Value)>>? PointsChanged;

    /// <summary>Asks where to save the CSV (set by the window); null cancels.</summary>
    public Func<string, string?> PickSaveFile { get; set; } = _ => null;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(DownloadCommand))]
    private string _title = "Select a Trend Log object.";

    [ObservableProperty]
    private string _summary = "";

    [ObservableProperty]
    private string _maxRecords = "10000";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(ExportCommand))]
    private bool _hasRecords;

    /// <summary>Empty the panel (on Disconnect).</summary>
    public void Reset()
    {
        _node = null;
        _records = [];
        _recordsOf = null;
        Rows.Clear();
        HasRecords = false;
        Summary = "";
        Title = "Select a Trend Log object.";
        PointsChanged?.Invoke([]);
        DownloadCommand.NotifyCanExecuteChanged();
    }

    public void Select(ObjectNode node)
    {
        _node = node;
        Title = $"{node.Title} ({node.Id}) on {node.DeviceNode.Title}";
        Summary = "Press Download to read the log buffer.";

        // The previous log's records must not stay on screen (or be exported) under this log's name.
        _records = [];
        _recordsOf = null;
        Rows.Clear();
        HasRecords = false;
        PointsChanged?.Invoke([]);
        DownloadCommand.NotifyCanExecuteChanged();
    }

    private bool CanDownload() => _node is not null;

    [RelayCommand(CanExecute = nameof(CanDownload))]
    private Task DownloadAsync() => main.RunAsync("Download trend log", async () =>
    {
        var node = _node!;
        var max = int.TryParse(MaxRecords, out var m) && m > 0 ? m : 10000;
        var progress = new Progress<(int Done, int Total)>(p => main.Status = $"Trend log {p.Done}/{p.Total} records …");
        var records = await main.ConnectedSchedules.ReadTrendLogAsync(node.DeviceNode.Address, node.Id, max, progress);
        if (_node != node)
        {
            // Another log was selected while this one downloaded.
            main.Write($"Downloaded {records.Count} records from {node.Id}, but another trend log is selected now; not shown.");
            return;
        }

        _records = records;
        _recordsOf = node;
        Rows.Clear();
        foreach (var r in _records)
        {
            var flags = r.Record.StatusFlags is { } f ? string.Concat(Enumerable.Range(0, Math.Min(4, f.Count)).Select(i => f[i] ? "1" : "0")) : "";
            Rows.Add(new TrendRow(TrendCsv.Timestamp(r.Record.Timestamp), r.Sequence?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "", BacnetNames.Of(r.Record.Kind), TrendCsv.Value(r.Record), flags));
        }

        HasRecords = _records.Count > 0;
        var points = _records.Select(r => (Time: ToDateTime(r.Record.Timestamp), Value: Number(r.Record.Value)))
            .Where(p => p.Time is not null && p.Value is not null)
            .Select(p => (p.Time!.Value, p.Value!.Value))
            .ToList();
        Summary = _records.Count == 0 ? "The log is empty." : $"{_records.Count} records, {Rows[0].Timestamp} to {Rows[^1].Timestamp}.";
        PointsChanged?.Invoke(points);
        main.Write($"Downloaded {_records.Count} records from {node.Id}.");
    });

    [RelayCommand(CanExecute = nameof(HasRecords))]
    private void Export()
    {
        var name = $"{_recordsOf?.Title ?? "trend"}.csv";
        foreach (var c in Path.GetInvalidFileNameChars())
        {
            name = name.Replace(c, '_');
        }

        if (PickSaveFile(name) is not { } path)
        {
            return;
        }

        try
        {
            using var w = new StreamWriter(path);
            TrendCsv.Write(w, _records);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Typically the file is open in Excel.
            main.Status = $"Could not save {Path.GetFileName(path)}: {ErrorText.Of(ex)}";
            main.Write($"Export CSV failed: {ex.Message}");
            return;
        }

        main.Write($"Exported {_records.Count} records to {path}.");
        main.Status = $"Saved {path}.";
    }

    private static DateTime? ToDateTime(BacnetDateTime t)
    {
        if (t.Date.ToDate() is not { } d || t.Time.Hour > 23 || t.Time.Minute > 59 || t.Time.Second > 59)
        {
            return null;
        }

        return d.ToDateTime(new TimeOnly(t.Time.Hour, t.Time.Minute, t.Time.Second));
    }

    private static double? Number(BacnetValue? v) => v switch
    {
        BacnetValue.RealValue r => r.Value,
        BacnetValue.DoubleValue d => d.Value,
        BacnetValue.UnsignedValue u => u.Value,
        BacnetValue.SignedValue s => s.Value,
        BacnetValue.EnumeratedValue e => e.Value,
        BacnetValue.BooleanValue b => b.Value ? 1 : 0,
        _ => null,
    };
}
