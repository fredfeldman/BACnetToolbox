using System.Collections;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;

namespace BACnetToolbox.App;

/// <summary>
/// <c>local:Copyable.Enabled="True"</c> on a ListBox of text lines (the logs): select lines with the mouse or Shift,
/// Ctrl+C copies them, and the context menu copies the selection or the whole list.
/// </summary>
public static class Copyable
{
    public static readonly DependencyProperty EnabledProperty =
        DependencyProperty.RegisterAttached("Enabled", typeof(bool), typeof(Copyable), new PropertyMetadata(false, OnEnabled));

    public static bool GetEnabled(DependencyObject d) => (bool)d.GetValue(EnabledProperty);

    public static void SetEnabled(DependencyObject d, bool value) => d.SetValue(EnabledProperty, value);

    private static void OnEnabled(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is not ListBox list || e.NewValue is not true)
        {
            return;
        }

        list.SelectionMode = SelectionMode.Extended;
        list.CommandBindings.Add(new CommandBinding(ApplicationCommands.Copy, (_, _) => CopySelection(list), (_, a) => a.CanExecute = list.Items.Count > 0));
        var copy = new MenuItem { Header = "_Copy", Command = ApplicationCommands.Copy, CommandTarget = list };
        var copyAll = new MenuItem { Header = "Copy _all" };
        copyAll.Click += (_, _) => SetClipboard(list.Items);
        var selectAll = new MenuItem { Header = "_Select all" };
        selectAll.Click += (_, _) => list.SelectAll();
        list.ContextMenu = new ContextMenu { Items = { copy, copyAll, selectAll } };
    }

    private static void CopySelection(ListBox list)
    {
        // The selection in the order shown, not the order clicked; nothing selected copies everything.
        var items = list.SelectedItems.Count == 0 ? list.Items.Cast<object>() : list.Items.Cast<object>().Where(list.SelectedItems.Contains);
        SetClipboard(items.ToList());
    }

    private static void SetClipboard(IEnumerable items)
    {
        var text = string.Join(Environment.NewLine, items.Cast<object>().Select(i => i?.ToString()));
        if (text.Length == 0)
        {
            return;
        }

        try
        {
            Clipboard.SetText(text);
        }
        catch (System.Runtime.InteropServices.COMException)
        {
            // Another program has the clipboard open; the user can try again.
        }
    }
}

/// <summary>
/// Ties every <see cref="Label"/> to the field after it in the same panel, so a screen reader names the field from
/// its label and the label's access key (an underscore in its text) moves the focus there.
/// </summary>
public static class FieldLabels
{
    public static void Apply(DependencyObject root)
    {
        foreach (var child in LogicalTreeHelper.GetChildren(root).OfType<DependencyObject>())
        {
            if (child is Panel panel)
            {
                Link(panel);
            }

            Apply(child);
        }
    }

    private static bool IsField(UIElement e) => e is TextBox or PasswordBox or Selector or RangeBase or DatePicker;

    private static void Link(Panel panel)
    {
        var children = panel.Children.OfType<UIElement>().ToList();
        for (var i = 0; i < children.Count; i++)
        {
            // A plain caption (fixed text, not bound) directly above or before a field names it.
            if (children[i] is TextBlock caption && i + 1 < children.Count && IsField(children[i + 1]) && children[i + 1] is Control captioned
                && !System.Windows.Data.BindingOperations.IsDataBound(caption, TextBlock.TextProperty) && caption.Text.Length is > 0 and < 40
                && string.IsNullOrEmpty(AutomationProperties.GetName(captioned)) && AutomationProperties.GetLabeledBy(captioned) is null)
            {
                AutomationProperties.SetLabeledBy(captioned, caption);
                continue;
            }

            if (children[i] is not Label { Target: null } label)
            {
                continue;
            }

            var field = children.Skip(i + 1).TakeWhile(c => c is not Label).Where(IsField).OfType<Control>().FirstOrDefault();
            if (field is null)
            {
                continue;
            }

            label.Target = field;
            if (string.IsNullOrEmpty(AutomationProperties.GetName(field)) && AutomationProperties.GetLabeledBy(field) is null)
            {
                AutomationProperties.SetLabeledBy(field, label);
            }
        }
    }
}
