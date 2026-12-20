using System.Globalization;
using BACnetToolbox.Project.Model;

namespace BACnetToolbox.Project.Export;

public enum InventoryChangeKind
{
    /// <summary>In the current inventory only.</summary>
    Added,

    /// <summary>In the earlier inventory only: not heard this time.</summary>
    Missing,

    /// <summary>Heard, but its details could not be read; earlier they could.</summary>
    NoAnswer,

    /// <summary>One field differs (firmware, address, object count …).</summary>
    Changed,
}

/// <param name="Field">For <see cref="InventoryChangeKind.Changed"/>: the column name, as in <see cref="DeviceInventory.Columns"/>.</param>
public sealed record InventoryChange(uint Instance, string Name, InventoryChangeKind Kind, string? Field = null, string? Before = null, string? After = null);

/// <summary>What changed on a site between two inventories: devices that came, went or stopped answering, and fields that differ.</summary>
public static class InventoryComparison
{
    private static readonly int ProblemColumn = Array.IndexOf(DeviceInventory.Columns, "Problem");
    private static readonly int ObjectsColumn = Array.IndexOf(DeviceInventory.Columns, "Objects");

    public static IReadOnlyList<InventoryChange> Compare(IEnumerable<SiteDevice> before, IEnumerable<SiteDevice> after)
    {
        var old = ByInstance(before);
        var now = ByInstance(after);
        var changes = new List<InventoryChange>();
        foreach (var instance in old.Keys.Union(now.Keys).Order())
        {
            var b = old.GetValueOrDefault(instance);
            var a = now.GetValueOrDefault(instance);
            if (b is null)
            {
                changes.Add(new(instance, a!.Name, InventoryChangeKind.Added));
                continue;
            }

            if (a is null)
            {
                changes.Add(new(instance, b.Name, InventoryChangeKind.Missing));
                continue;
            }

            var name = a.Name.Length > 0 ? a.Name : b.Name;
            if (a.Problem.Length > 0 && b.Problem.Length == 0)
            {
                changes.Add(new(instance, name, InventoryChangeKind.NoAnswer, After: a.Problem));
            }

            var (x, y) = (DeviceInventory.Cells(b), DeviceInventory.Cells(a));
            for (var i = 1; i < DeviceInventory.Columns.Length; i++)
            {
                // With a problem on either side an empty field was not read, so it is not a change; nor is a count a device refused.
                var unread = (x[i].Length == 0 || y[i].Length == 0) && (i == ObjectsColumn || a.Problem.Length > 0 || b.Problem.Length > 0);
                if (i != ProblemColumn && !unread && !string.Equals(x[i], y[i], StringComparison.Ordinal))
                {
                    changes.Add(new(instance, name, InventoryChangeKind.Changed, DeviceInventory.Columns[i], x[i], y[i]));
                }
            }
        }

        return changes;
    }

    /// <summary>Device 1201 "AHU-1": Firmware "1.2" → "1.3".</summary>
    public static string Describe(InventoryChange c)
    {
        var device = string.Create(CultureInfo.InvariantCulture, $"Device {c.Instance}{(c.Name.Length > 0 ? $" \"{c.Name}\"" : "")}");
        return c.Kind switch
        {
            InventoryChangeKind.Added => $"{device}: new",
            InventoryChangeKind.Missing => $"{device}: not heard",
            InventoryChangeKind.NoAnswer => $"{device}: {c.After}",
            _ => $"{device}: {c.Field} \"{c.Before}\" → \"{c.After}\"",
        };
    }

    private static Dictionary<uint, SiteDevice> ByInstance(IEnumerable<SiteDevice> devices) =>
        devices.GroupBy(d => d.Instance).ToDictionary(g => g.Key, g => g.First());
}
