using System.Collections.ObjectModel;
using System.Globalization;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Constructed;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BACnetToolbox.App.ViewModels;

/// <summary>One switching time of a day.</summary>
public sealed partial class ScheduleEntry : ObservableObject
{
    [ObservableProperty]
    private string _time = "08:00";

    [ObservableProperty]
    private string _value = "";
}

/// <summary>One day of the weekly schedule.</summary>
public sealed class ScheduleDay(string name)
{
    public string Name { get; } = name;

    public ObservableCollection<ScheduleEntry> Entries { get; } = [];
}

/// <summary>Weekly schedule editor (and the exception schedule, read-only) for a Schedule object [135 §12.24].</summary>
public sealed partial class ScheduleViewModel(MainViewModel main) : ObservableObject
{
    private static readonly string[] DayNames = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

    private ObjectNode? _node;

    /// <summary>The value type the schedule uses (from its entries or default), for parsing edited values.</summary>
    private string _valueType = "real";

    public ObservableCollection<ScheduleDay> Days { get; } = [];

    public ObservableCollection<string> Exceptions { get; } = [];

    [ObservableProperty]
    private string _title = "Select a Schedule object.";

    [ObservableProperty]
    private string _summary = "";

    [ObservableProperty]
    private ScheduleDay? _selectedDay;

    [ObservableProperty]
    private ScheduleEntry? _selectedEntry;

    [ObservableProperty]
    private bool _isLoaded;

    /// <summary>The schedule last asked for (Reload retries it even when its read failed).</summary>
    private ObjectNode? _requested;

    private int _loads;

    /// <summary>Empty the panel (on Disconnect), so Write has nothing from the old connection to send.</summary>
    public void Reset()
    {
        _loads++;
        _requested = null;
        _node = null;
        IsLoaded = false;
        Days.Clear();
        Exceptions.Clear();
        SelectedDay = null;
        Summary = "";
        Title = "Select a Schedule object.";
    }

    /// <summary>
    /// Read and show a schedule. Until the read succeeds the view is empty and has no target, so Write cannot send
    /// the previous schedule's week to this one; a read overtaken by a later one is dropped.
    /// </summary>
    public async Task LoadAsync(ObjectNode node)
    {
        var ticket = ++_loads;
        var title = $"{node.Title} ({node.Id}) on {node.DeviceNode.Title}";
        _requested = node;
        _node = null;
        IsLoaded = false;
        Days.Clear();
        Exceptions.Clear();
        SelectedDay = null;
        Summary = "";
        Title = title + " (reading …)";
        ScheduleData data;
        try
        {
            data = await main.ConnectedSchedules.ReadScheduleAsync(node.DeviceNode.Address, node.Id);
        }
        catch
        {
            if (ticket == _loads)
            {
                Title = title + " (not read)";
            }

            throw;
        }

        if (ticket != _loads)
        {
            return;
        }

        _node = node;
        Title = title;
        var sample = data.Weekly?.SelectMany(d => d.Entries).Select(e => e.Value).FirstOrDefault(v => v is not BacnetValue.NullValue)
            ?? (data.Default is BacnetValue.NullValue ? null : data.Default)
            ?? data.PresentValue;
        _valueType = sample switch
        {
            BacnetValue.EnumeratedValue => "enumerated",
            BacnetValue.UnsignedValue => "unsigned",
            BacnetValue.SignedValue => "signed",
            BacnetValue.BooleanValue => "boolean",
            BacnetValue.DoubleValue => "double",
            _ => "real",
        };

        Days.Clear();
        for (var d = 0; d < 7; d++)
        {
            var day = new ScheduleDay(DayNames[d]);
            if (data.Weekly is { } week && d < week.Count)
            {
                foreach (var tv in week[d].Entries)
                {
                    day.Entries.Add(new ScheduleEntry { Time = TimeText(tv.Time), Value = ValueText(tv.Value) });
                }
            }

            Days.Add(day);
        }

        SelectedDay = Days[0];
        Exceptions.Clear();
        foreach (var e in data.Exceptions ?? [])
        {
            var when = e.CalendarReference is { } cal ? $"calendar {cal}" : e.Entry?.ToString() ?? "?";
            Exceptions.Add($"{when}, priority {e.Priority}: " + (e.TimeValues.Count == 0 ? "(no times)" : string.Join(", ", e.TimeValues.Select(tv => $"{TimeText(tv.Time)} → {ValueText(tv.Value)}"))));
        }

        var period = data.EffectivePeriod is { } p ? $"{p.Start} to {p.End}" : "not given";
        Summary = $"Present value {(data.PresentValue is { } pv ? ValueText(pv) : "?")} · default {(data.Default is { } dv ? ValueText(dv) : "?")} · effective {period} · values are {_valueType} (\"null\" relinquishes)";
        if (data.Weekly is null)
        {
            Summary += " · this schedule has no Weekly_Schedule";
        }

        IsLoaded = data.Weekly is not null;
    }

    private static string TimeText(BacnetTime t) =>
        t.Hour == BacnetTime.Unspecified ? t.ToString() : string.Create(CultureInfo.InvariantCulture, $"{t.Hour:00}:{t.Minute:00}") + (t.Second is 0 or BacnetTime.Unspecified ? "" : string.Create(CultureInfo.InvariantCulture, $":{t.Second:00}"));

    private static string ValueText(BacnetValue v) => v switch
    {
        BacnetValue.NullValue => "null",
        BacnetValue.RealValue r => r.Value.ToString("R", CultureInfo.InvariantCulture),
        BacnetValue.EnumeratedValue e => e.Value.ToString(CultureInfo.InvariantCulture),
        BacnetValue.UnsignedValue u => u.Value.ToString(CultureInfo.InvariantCulture),
        BacnetValue.BooleanValue b => b.Value ? "true" : "false",
        _ => v.ToString(),
    };

    [RelayCommand]
    private void AddEntry()
    {
        if (SelectedDay is { } day)
        {
            var entry = new ScheduleEntry { Time = "08:00", Value = day.Entries.LastOrDefault()?.Value ?? "0" };
            day.Entries.Add(entry);
            SelectedEntry = entry;
        }
    }

    [RelayCommand]
    private void RemoveEntry()
    {
        if (SelectedDay is { } day && SelectedEntry is { } entry)
        {
            day.Entries.Remove(entry);
        }
    }

    /// <summary>Copy the selected day's entries to Monday–Friday.</summary>
    [RelayCommand]
    private void CopyToWeekdays()
    {
        if (SelectedDay is not { } source)
        {
            return;
        }

        foreach (var day in Days.Take(5).Where(d => d != source))
        {
            day.Entries.Clear();
            foreach (var e in source.Entries)
            {
                day.Entries.Add(new ScheduleEntry { Time = e.Time, Value = e.Value });
            }
        }
    }

    [RelayCommand]
    private Task ReloadAsync() => (_requested ?? _node) is { } n ? main.RunAsync("Read schedule", () => LoadAsync(n)) : Task.CompletedTask;

    [RelayCommand]
    private Task WriteAsync()
    {
        if (_node is not { } node || !IsLoaded)
        {
            return Task.CompletedTask;
        }

        return main.RunAsync("Write weekly schedule", async () =>
        {
            _ = main.ConnectedSchedules; // say "connect first" before asking, not after
            var week = Days.Select(d => new DailySchedule([.. d.Entries.Select(e => new TimeValue(ParseTime(e.Time, d.Name), ParseValue(e.Value, node.Id))).OrderBy(tv => tv.Time.Hour).ThenBy(tv => tv.Time.Minute).ThenBy(tv => tv.Time.Second)])).ToList();
            if (!main.ConfirmChange($"Write the weekly schedule of {node.Id} on device {node.DeviceNode.Device.Instance} ({week.Sum(d => d.Entries.Count)} switching times)?"))
            {
                return;
            }

            await main.ConnectedSchedules.WriteWeeklyAsync(node.DeviceNode.Address, node.Id, week);
            main.Write($"Wrote the weekly schedule of {node.Id}.");
            await LoadAsync(node);
        });
    }

    private static BacnetTime ParseTime(string text, string day)
    {
        if (!TimeOnly.TryParseExact(text.Trim(), ["H:mm", "HH:mm", "H:mm:ss", "HH:mm:ss"], CultureInfo.InvariantCulture, DateTimeStyles.None, out var t))
        {
            throw new FormatException($"{day}: '{text}' is not a time (use HH:mm).");
        }

        return BacnetTime.FromTime(t);
    }

    private BacnetValue ParseValue(string text, ObjectIdentifier schedule) =>
        text.Trim().Equals("null", StringComparison.OrdinalIgnoreCase) ? BacnetValue.Null : BacnetParse.ParseValue(text.Trim(), _valueType, schedule, PropertyIdentifier.PresentValue);
}
