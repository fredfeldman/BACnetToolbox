using System.IO;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace BACnetToolbox.App.ViewModels;

/// <summary>
/// What went wrong, said for the person at the PC: the usual Windows errors for serial ports, UDP ports and files
/// get a sentence about the cause and what to do. Anything else keeps its own message.
/// </summary>
public static partial class ErrorText
{
    public static string Of(Exception ex)
    {
        var message = ex.Message.Trim();
        var port = ComPort().Match(message) is { Success: true } m ? m.Value : null;
        return ex switch
        {
            UnauthorizedAccessException when port is not null =>
                $"{port} is in use by another program (a terminal, another BACnet tool or a second copy of this one), or Windows refused it. Close the other program and try again.",
            IOException when port is not null && (ex is FileNotFoundException || message.Contains("does not exist", StringComparison.OrdinalIgnoreCase)) =>
                $"{port} is not on this PC: the adapter may be unplugged. Plug it in and press ↻ to list the ports again.",
            IOException when port is not null && message.Contains("semaphore timeout", StringComparison.OrdinalIgnoreCase) =>
                $"{port} stopped answering: the USB adapter may have been unplugged or reset.",
            UnauthorizedAccessException when PathIn(message) is { } path =>
                $"Windows refused access to {path}. Pick a folder you can write to, or close the program that has the file open.",
            IOException when PathIn(message) is { } path && message.Contains("being used by another process", StringComparison.OrdinalIgnoreCase) =>
                $"{path} is open in another program (Excel, Wireshark …). Close it there, or pick another name.",
            FileNotFoundException f when f.FileName is not null => $"{Path.GetFileName(f.FileName)} was not found: it may have been moved or deleted.",
            DirectoryNotFoundException => "The folder was not found: it may have been moved, deleted or be on a drive that is not connected.",
            SocketException { SocketErrorCode: SocketError.AddressAlreadyInUse } =>
                "The UDP port is in use by another program. Choose another UDP port, or close the other program.",
            SocketException { SocketErrorCode: SocketError.AddressNotAvailable } =>
                "That address is not on this PC any more (the network may have changed). Choose the interface again.",
            SocketException { SocketErrorCode: SocketError.NetworkUnreachable or SocketError.HostUnreachable } =>
                "The network cannot reach that address: check the cable, the interface and the address.",
            SocketException { SocketErrorCode: SocketError.ConnectionRefused } =>
                "Nothing is listening at that address and port (connection refused). Check the address and that the program there is running.",
            _ => message,
        };
    }

    private static string? PathIn(string message) =>
        QuotedPath().Match(message) is { Success: true } m ? Path.GetFileName(m.Groups[1].Value.TrimEnd('\\', '/')) is { Length: > 0 } name ? name : m.Groups[1].Value : null;

    [GeneratedRegex(@"\bCOM\d+\b", RegexOptions.IgnoreCase)]
    private static partial Regex ComPort();

    [GeneratedRegex(@"'([A-Za-z]:\\[^']*|\\\\[^']*)'")]
    private static partial Regex QuotedPath();
}
