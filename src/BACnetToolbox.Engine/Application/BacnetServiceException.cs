using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Application;

/// <summary>
/// The device answered a confirmed request with Error, Reject or Abort. <see cref="Error"/> holds the
/// decoded error body (a <see cref="BacnetError"/> or one of the constructed errors) for Error PDUs.
/// </summary>
public sealed class BacnetServiceException : Exception
{
    public BacnetServiceException(Apdu response, object? error)
        : base(Describe(response, error))
    {
        Response = response;
        Error = error;
    }

    public BacnetServiceException()
    {
        Response = new AbortPdu(false, 0, Protocol.AbortReason.Other);
    }

    public BacnetServiceException(string message)
        : base(message)
    {
        Response = new AbortPdu(false, 0, Protocol.AbortReason.Other);
    }

    public BacnetServiceException(string message, Exception innerException)
        : base(message, innerException)
    {
        Response = new AbortPdu(false, 0, Protocol.AbortReason.Other);
    }

    public Apdu Response { get; }

    public object? Error { get; }

    /// <summary>The error class and code, from the basic Error or the error inside a constructed one.</summary>
    public BacnetError? BasicError => Error switch
    {
        BacnetError e => e,
        ElementError e => e.Error,
        WritePropertyMultipleError e => e.Error,
        PrivateTransferError e => e.Error,
        VtCloseError e => e.Error,
        SubscribeCovPropertyMultipleError e => e.Error,
        _ => null,
    };

    public Protocol.RejectReason? RejectReason => (Response as RejectPdu)?.Reason;

    public Protocol.AbortReason? AbortReason => (Response as AbortPdu)?.Reason;

    private static string Describe(Apdu response, object? error) => response switch
    {
        ErrorPdu e => $"{BacnetNames.Of(e.Service)} error: {error}",
        RejectPdu r => $"rejected: {BacnetNames.Of(r.Reason)}",
        AbortPdu a => $"aborted by {(a.FromServer ? "device" : "client")}: {BacnetNames.Of(a.Reason)}",
        _ => response.ToString(),
    };
}
