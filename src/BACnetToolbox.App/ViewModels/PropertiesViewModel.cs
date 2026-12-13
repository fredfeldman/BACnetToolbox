using System.Collections.ObjectModel;
using System.Globalization;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BACnetToolbox.App.ViewModels;

/// <summary>One property of the selected object.</summary>
public sealed record PropertyRow(PropertyIdentifier Property, string Name, string Value, string? Error, ReadResult Raw);

/// <summary>One of the 16 Priority_Array slots.</summary>
public sealed record PrioritySlot(int Priority, string Value, bool IsActive, string Meaning);

/// <summary>The property grid for the selected object, with write / relinquish and the priority array.</summary>
public sealed partial class PropertiesViewModel(MainViewModel main) : ObservableObject
{
    private static readonly string[] PriorityMeanings =
    [
        "", "Manual life safety", "Automatic life safety", "", "", "Critical equipment control", "Minimum on/off", "", "Manual operator",
        "", "", "", "", "", "", "", "",
    ];

    private DeviceNode? _device;

    public ObservableCollection<PropertyRow> Rows { get; } = [];

    public ObservableCollection<PrioritySlot> PriorityArray { get; } = [];

    public IReadOnlyList<string> ValueTypes { get; } = ["auto", .. BacnetParse.ValueTypes];

    public IReadOnlyList<string> Priorities { get; } = ["none", .. Enumerable.Range(1, 16).Select(i => i.ToString(CultureInfo.InvariantCulture))];

    [ObservableProperty]
    private string _title = "Select a device or object in the network map.";

    [ObservableProperty]
    private ObjectIdentifier? _object;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(WatchPropertyCommand))]
    private PropertyRow? _selectedRow;

    [ObservableProperty]
    private string _writeProperty = "present-value";

    [ObservableProperty]
    private string _writeValue = "";

    [ObservableProperty]
    private string _writeType = "auto";

    [ObservableProperty]
    private string _writePriority = "none";

    [ObservableProperty]
    private bool _isCommandable;

    partial void OnSelectedRowChanged(PropertyRow? value)
    {
        if (value is null)
        {
            return;
        }

        WriteProperty = value.Name;
        if (value.Raw.Value is [var single] && single is not BacnetValue.ConstructedValue)
        {
            WriteValue = single switch
            {
                BacnetValue.RealValue r => r.Value.ToString("R", CultureInfo.InvariantCulture),
                BacnetValue.CharacterStringValue s => s.Value.Value,
                BacnetValue.UnsignedValue u => u.Value.ToString(CultureInfo.InvariantCulture),
                BacnetValue.EnumeratedValue e => e.Value.ToString(CultureInfo.InvariantCulture),
                BacnetValue.BooleanValue b => b.Value ? "true" : "false",
                _ => single.ToString(),
            };
        }
    }

    private int _loads;

    /// <summary>Empty the panel (on Disconnect): what it showed came from a connection that is gone.</summary>
    public void Reset()
    {
        _loads++;
        _device = null;
        Object = null;
        Rows.Clear();
        PriorityArray.Clear();
        IsCommandable = false;
        SelectedRow = null;
        Title = "Select a device or object in the network map.";
    }

    /// <summary>
    /// Read and show an object's properties. Until the read succeeds the view is empty and has no target, so Write
    /// cannot reach the previous object under the new one's title; a read overtaken by a later one is dropped.
    /// Returns false when it was dropped.
    /// </summary>
    public async Task<bool> LoadAsync(DeviceNode device, ObjectIdentifier obj)
    {
        var ticket = ++_loads;
        var title = obj.Type == ObjectType.Device ? $"{device.Title} — device object" : $"{device.Title} — {obj}";
        _device = null;
        Object = null;
        Rows.Clear();
        PriorityArray.Clear();
        IsCommandable = false;
        Title = title + " (reading …)";
        IReadOnlyList<ReadResult> rows;
        try
        {
            rows = await main.ConnectedExplorer.ReadAllPropertiesAsync(device.Address, obj);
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
            return false;
        }

        _device = device;
        Object = obj;
        Title = title;
        Show(obj, rows);
        return true;
    }

    private void Show(ObjectIdentifier obj, IReadOnlyList<ReadResult> rows)
    {
        Rows.Clear();
        foreach (var r in rows)
        {
            var value = r.Value is { } v ? string.Join(Environment.NewLine, BacnetText.FormatProperty(obj, r.Property, r.ArrayIndex, v)) : "";
            var error = r.Error is { } e ? $"{BacnetNames.Of(e.Class)}: {BacnetNames.Of(e.Code)}" : null;
            Rows.Add(new PropertyRow(r.Property, BacnetNames.Of(r.Property), value, error, r));
        }

        PriorityArray.Clear();
        var slots = DeviceExplorer.PrioritySlots(rows);
        IsCommandable = slots is not null;
        if (slots is not null)
        {
            for (var i = 0; i < 16; i++)
            {
                PriorityArray.Add(new PrioritySlot(i + 1, slots[i] is { } s ? BacnetText.FormatValue(obj, PropertyIdentifier.PresentValue, s) : "—", slots[i] is not null, PriorityMeanings[i + 1]));
            }
        }
    }

    [RelayCommand]
    private Task RefreshAsync() => _device is { } d && Object is { } o
        ? main.RunAsync($"Read {o}", () => LoadAsync(d, o))
        : Task.CompletedTask;

    [RelayCommand]
    private Task WriteAsync() => WriteCoreAsync(relinquish: false);

    [RelayCommand]
    private Task RelinquishAsync() => WriteCoreAsync(relinquish: true);

    private Task WriteCoreAsync(bool relinquish)
    {
        if (_device is not { } device || Object is not { } obj)
        {
            return Task.CompletedTask;
        }

        return main.RunAsync(relinquish ? "Relinquish" : "Write", async () =>
        {
            var property = BacnetParse.ParseProperty(WriteProperty.Trim());
            byte? priority = WritePriority == "none" ? null : byte.Parse(WritePriority, CultureInfo.InvariantCulture);
            if (relinquish && priority is null)
            {
                throw new ArgumentException("Relinquish needs a priority (1–16).");
            }

            var value = relinquish ? BacnetValue.Null : BacnetParse.ParseValue(WriteValue.Trim(), WriteType == "auto" ? null : WriteType, obj, property);
            var target = $"{obj} {BacnetNames.Of(property)}" + (priority is { } p ? $" at priority {p}" : "");
            var what = relinquish ? $"Relinquish {target} on device {device.Device.Instance}?" : $"Write {value} to {target} on device {device.Device.Instance}?";
            _ = main.ConnectedExplorer; // say "connect first" before asking, not after
            if (!main.ConfirmChange(what))
            {
                return;
            }

            await main.ConnectedExplorer.WriteAsync(device.Address, obj, property, [value], priority);
            main.Write(relinquish ? $"Relinquished {target}." : $"Wrote {value} to {target}.");
            await LoadAsync(device, obj);
        });
    }

    [RelayCommand]
    private Task WatchAsync() => _device is { } d && Object is { } o
        ? main.Cov.SubscribeAsync(d, o)
        : Task.CompletedTask;

    /// <summary>All selected rows (the window sets this; several rows are watched in one subscription).</summary>
    public IReadOnlyList<PropertyRow> SelectedRows { get; set; } = [];

    private bool CanWatchProperty() => SelectedRow is not null && Object is not null;

    /// <summary>
    /// Watch the selected property with SubscribeCOVProperty [135 §13.15], or several selected properties in one
    /// SubscribeCOVPropertyMultiple [135 §13.16].
    /// </summary>
    [RelayCommand(CanExecute = nameof(CanWatchProperty))]
    private Task WatchPropertyAsync()
    {
        if (_device is not { } d || Object is not { } o || SelectedRow is not { } row)
        {
            return Task.CompletedTask;
        }

        var many = SelectedRows.Select(r => r.Property).Distinct().ToList();
        return many.Count > 1 ? main.Cov.SubscribeMultipleAsync(d, o, many) : main.Cov.SubscribeAsync(d, o, row.Property);
    }
}
