using System.Globalization;
using System.Net;
using System.Windows;
using BACnetToolbox.Api;
using BACnetToolbox.Hosting;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.App.ViewModels;

/// <summary>
/// The window as the integration API's connection host: a client's connect or disconnect runs here, on the UI
/// thread, so the fields, the network map and the log show it as if the user had pressed Connect. The tab the user
/// is on does not change, and no dialog opens for an API request.
/// </summary>
public sealed partial class MainViewModel : IConnectionHost
{
    public ApiViewModel Api { get; }

    async Task<string> IConnectionHost.ConnectBipAsync(IPAddress local, int port, IPEndPoint? bbmd, string client, CancellationToken ct) =>
        await OnUiAsync(async () =>
        {
            if (IsConnected)
            {
                throw new InvalidOperationException($"Already connected ({Session.Port?.Name}): DELETE /connection first.");
            }

            var choice = Interfaces.FirstOrDefault(i => i.Address.Equals(local))
                ?? throw new ArgumentException($"{local} is not one of this PC's interfaces (GET /networks lists them).");
            var bip = await DatalinkFactory.OpenBipAsync(new BipPortOptions { LocalAddress = local, Port = port, ReuseAddress = true, ForeignDeviceBbmd = bbmd }, Write, ct);

            // The fields show what the client connected with.
            Datalink = BipLink;
            SelectedInterface = choice;
            Port = port.ToString(CultureInfo.InvariantCulture);
            Bbmd = bbmd?.ToString() ?? "";
            Start(bip, askAboutMap: false);
            Write($"Connected: {bip.Name} (for API client {client})");
            Status = $"Connected by API client {client}.";
            return bip.Name;
        });

    async Task IConnectionHost.DisconnectAsync(string client) =>
        await OnUiAsync(async () =>
        {
            if (IsConnected)
            {
                await DisconnectAsync();
                Status = $"Disconnected by API client {client}.";
            }

            return true;
        });

    internal static Task<T> OnUiAsync<T>(Func<Task<T>> body) =>
        Application.Current?.Dispatcher is { } d ? d.InvokeAsync(body).Task.Unwrap() : body();
}
