using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using CommunityToolkit.Mvvm.ComponentModel;

namespace BACnetToolbox.App.ViewModels;

/// <summary>A grid row whose figures change while a capture runs: the row object stays, so it stays selected.</summary>
public sealed partial class LiveRow<T>(T value) : ObservableObject
{
    [ObservableProperty]
    private T _value = value;

    /// <summary>What a screen reader gives for the row: the row's own text, not the wrapper's class name.</summary>
    public override string ToString() => Value?.ToString() ?? "";
}

/// <summary>
/// Refreshing the analyzers' grids while a capture runs, touching only what changed. Clearing and refilling a grid
/// every half second drops the user's selection, so a row could not be selected or copied.
/// </summary>
internal static class LiveList
{
    /// <summary>Make <paramref name="target"/> show <paramref name="rows"/>, in that order. Rows equal to one shown keep their place and identity.</summary>
    public static void Sync<T>(ObservableCollection<T> target, IReadOnlyList<T> rows)
    {
        var comparer = EqualityComparer<T>.Default;
        if (target.Count == rows.Count && target.SequenceEqual(rows, comparer))
        {
            return;
        }

        var wanted = new HashSet<T>(rows, comparer);
        for (var i = target.Count - 1; i >= 0; i--)
        {
            if (!wanted.Contains(target[i]))
            {
                target.RemoveAt(i);
            }
        }

        for (var i = 0; i < rows.Count; i++)
        {
            if (i < target.Count && comparer.Equals(target[i], rows[i]))
            {
                continue;
            }

            var at = IndexOf(target, rows[i], i + 1, comparer);
            if (at >= 0)
            {
                target.Move(at, i);
            }
            else
            {
                target.Insert(i, rows[i]);
            }
        }

        while (target.Count > rows.Count)
        {
            target.RemoveAt(target.Count - 1);
        }
    }

    /// <summary>
    /// Make <paramref name="target"/> show <paramref name="rows"/>, matched by <paramref name="key"/>: a row already
    /// shown is updated in place (and moved if the order changed), so a selected device or node stays selected while
    /// its counters go up.
    /// </summary>
    public static void Sync<T, TKey>(ObservableCollection<LiveRow<T>> target, IReadOnlyList<T> rows, Func<T, TKey> key)
        where TKey : notnull
    {
        var shown = new Dictionary<TKey, LiveRow<T>>();
        foreach (var row in target)
        {
            shown.TryAdd(key(row.Value), row);
        }

        var wanted = new HashSet<TKey>(rows.Select(key));
        for (var i = target.Count - 1; i >= 0; i--)
        {
            if (!wanted.Contains(key(target[i].Value)) || !ReferenceEquals(shown[key(target[i].Value)], target[i]))
            {
                target.RemoveAt(i);
            }
        }

        for (var i = 0; i < rows.Count; i++)
        {
            if (shown.Remove(key(rows[i]), out var row) && target.IndexOf(row) is var at and >= 0)
            {
                if (!EqualityComparer<T>.Default.Equals(row.Value, rows[i]))
                {
                    row.Value = rows[i];
                }

                if (at != i)
                {
                    target.Move(at, i);
                }
            }
            else
            {
                target.Insert(Math.Min(i, target.Count), new LiveRow<T>(rows[i]));
            }
        }

        while (target.Count > rows.Count)
        {
            target.RemoveAt(target.Count - 1);
        }
    }

    private static int IndexOf<T>(ObservableCollection<T> list, T item, int from, EqualityComparer<T> comparer)
    {
        for (var i = from; i < list.Count; i++)
        {
            if (comparer.Equals(list[i], item))
            {
                return i;
            }
        }

        return -1;
    }
}

/// <summary>
/// The live packet or frame list: it keeps the newest <see cref="Limit"/> rows, dropping the oldest in blocks (one
/// reset of the view per block rather than one event per row), so a long capture keeps showing what is arriving.
/// </summary>
public sealed class RollingRows<T>(int limit) : ObservableCollection<T>
{
    public int Limit { get; } = limit;

    /// <summary>Rows dropped from the front so far (they are still in the analysis and any saved file).</summary>
    public long Dropped { get; private set; }

    /// <summary>Add a row; past the limit, drop the oldest tenth. Returns how many were dropped now.</summary>
    public int AddRolling(T row)
    {
        Add(row);
        if (Count <= Limit)
        {
            return 0;
        }

        var drop = Math.Max(1, Limit / 10);
        ((List<T>)Items).RemoveRange(0, drop);
        Dropped += drop;
        OnPropertyChanged(new PropertyChangedEventArgs(nameof(Count)));
        OnPropertyChanged(new PropertyChangedEventArgs("Item[]"));
        OnCollectionChanged(new NotifyCollectionChangedEventArgs(NotifyCollectionChangedAction.Reset));
        return drop;
    }

    protected override void ClearItems()
    {
        Dropped = 0;
        base.ClearItems();
    }
}
