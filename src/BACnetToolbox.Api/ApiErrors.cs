using System.Net.Sockets;
using System.Text.Json;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Protocol;
using Microsoft.AspNetCore.Http;

namespace BACnetToolbox.Api;

/// <summary>An error with the HTTP status the client should get.</summary>
public sealed class ApiException(int status, string message) : Exception(message)
{
    public int Status { get; } = status;
}

/// <summary>The body of every error response.</summary>
public sealed record ApiErrorView(int Status, string Error, BacnetErrorView? Bacnet = null);

/// <summary>A BACnet Error PDU's class and code, by their standard names.</summary>
public sealed record BacnetErrorView(string Class, string Code);

/// <summary>Maps exceptions to HTTP statuses and short messages. Messages never carry the token.</summary>
public static class ApiErrors
{
    public static ApiErrorView Describe(Exception ex) => ex switch
    {
        ApiException a => new(a.Status, a.Message),
        BacnetServiceException b => new(StatusCodes.Status502BadGateway, "The device refused: " + b.Message,
            b.BasicError is { } e ? new BacnetErrorView(BacnetNames.Of(e.Class), BacnetNames.Of(e.Code)) : null),
        TimeoutException => new(StatusCodes.Status504GatewayTimeout, "No answer: " + ex.Message),
        KeyNotFoundException => new(StatusCodes.Status404NotFound, ex.Message),
        BadHttpRequestException { StatusCode: StatusCodes.Status413PayloadTooLarge } => new(StatusCodes.Status413PayloadTooLarge, "The request is too large: " + ex.Message),
        JsonException or BadHttpRequestException => new(StatusCodes.Status400BadRequest, "The request body is not valid JSON for this request: " + ex.Message),
        FormatException or ArgumentException or OverflowException => new(StatusCodes.Status400BadRequest, ex.Message),
        InvalidOperationException => new(StatusCodes.Status409Conflict, ex.Message),
        SocketException { SocketErrorCode: SocketError.AddressAlreadyInUse } => new(StatusCodes.Status409Conflict, "That UDP port is in use by another program: " + ex.Message),
        SocketException or IOException => new(StatusCodes.Status502BadGateway, ex.Message),
        _ => new(StatusCodes.Status500InternalServerError, $"Unexpected error ({ex.GetType().Name}): {ex.Message}"),
    };
}
