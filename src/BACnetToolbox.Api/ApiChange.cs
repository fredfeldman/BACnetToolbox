namespace BACnetToolbox.Api;

/// <summary>A request that would change something on a device, as shown to whoever approves it (the person at the app).</summary>
/// <param name="Client">The client's self-declared name.</param>
/// <param name="Address">The client's IP address.</param>
/// <param name="Level">The level the change needs.</param>
/// <param name="Action">What will happen, in words ("write av:1 present-value = 21.5 at priority 8 on device 1234"). Never a password.</param>
public sealed record ApiChange(string Client, string Address, ApiLevel Level, string Action);

/// <summary>Asks whether a change may go ahead (the window shows its confirm dialog). False refuses it with 403.</summary>
public delegate Task<bool> ApiApprover(ApiChange change, CancellationToken cancellationToken);
