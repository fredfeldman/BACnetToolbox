using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;

namespace BACnetToolbox.Api;

/// <summary>An API request a tool makes.</summary>
internal sealed record McpRequest(string Method, string Path, QueryString Query, string? Json = null);

/// <summary>
/// One MCP tool: a name, a JSON schema for its arguments, hints for the assistant, the level it needs (tools above the
/// server's level are not listed; the route refuses them anyway) and the API request it makes.
/// </summary>
internal sealed record McpTool(
    string Name,
    string Title,
    string Description,
    ApiLevel Level,
    bool ReadOnly,
    bool Destructive,
    bool Idempotent,
    bool OpenWorld,
    string Schema,
    Func<McpArgs, McpRequest> Request);

/// <summary>The tools: the API's routes under names an assistant can use.</summary>
internal static class McpTools
{
    private const string B = ApiServer.BasePath;

    private const string Device = """{"type":"integer","minimum":0,"maximum":4194302,"description":"Device instance, e.g. 1234"}""";

    private const string Object = """{"type":"string","description":"Object, e.g. av:1, ai:3, binary-output,2 or device:1234"}""";

    private const string Property = """{"type":"string","description":"Property, e.g. present-value (pv), object-name, priority-array"}""";

    private const string Index = """{"type":"integer","minimum":0,"description":"Array index (0 = the length); omit for the whole value"}""";

    public static IReadOnlyList<McpTool> All { get; } =
    [
        new("get_status", "Server status",
            "The server's level (read, write or device-control), whether it is connected and over what, and how many devices it has heard.",
            ApiLevel.Read, true, false, true, false, Schema("{}"),
            _ => new(HttpMethods.Get, $"{B}/status", QueryString.Empty)),

        new("list_networks", "Local networks",
            "This PC's network interfaces (and loopback), to name one for connect.",
            ApiLevel.Read, true, false, true, false, Schema("{}"),
            _ => new(HttpMethods.Get, $"{B}/networks", QueryString.Empty)),

        new("connect", "Connect over BACnet/IP",
            "Open a BACnet/IP connection on the interface the person names. Listening only; nothing is sent until discover or a read. In the app, the window uses this connection too.",
            ApiLevel.Read, false, false, false, true,
            Schema("""{"interface":{"type":"string","description":"Address of a local interface from list_networks, e.g. 127.0.0.1"},"port":{"type":"integer","minimum":1,"maximum":65535,"description":"UDP port, default 47808"},"bbmd":{"type":"string","description":"BBMD to register with as a foreign device, address[:port]"} }""", "interface"),
            a => new(HttpMethods.Post, $"{B}/connection", QueryString.Empty, Body(new JsonObject { ["datalink"] = "bip", ["interface"] = a.String("interface"), ["port"] = a.Int("port"), ["bbmd"] = a.OptionalString("bbmd") }))),

        new("disconnect", "Disconnect",
            "Close the connection (in the app, the window's connection too). The server's COV subscriptions end with it.",
            ApiLevel.Read, false, false, true, false, Schema("{}"),
            _ => new(HttpMethods.Delete, $"{B}/connection", QueryString.Empty)),

        new("discover", "Discover devices",
            "Send Who-Is and listen; returns the devices and routers heard. Waits for the result (seconds plus a little).",
            ApiLevel.Read, true, false, true, true,
            Schema("""{"low":{"type":"integer","minimum":0,"maximum":4194303,"description":"Lowest instance (with high)"},"high":{"type":"integer","minimum":0,"maximum":4194303,"description":"Highest instance (with low)"},"seconds":{"type":"number","exclusiveMinimum":0,"maximum":300,"description":"How long to listen, default 3"},"address":{"type":"string","description":"Send the Who-Is to this address only instead of broadcasting"} }"""),
            a => new(HttpMethods.Post, $"{B}/discover", QueryString.Empty, Body(new JsonObject { ["low"] = a.Int("low"), ["high"] = a.Int("high"), ["seconds"] = a.Number("seconds"), ["address"] = a.OptionalString("address") }))),

        new("list_devices", "Devices heard",
            "The devices heard on this connection so far (instance, address, vendor, max APDU, segmentation).",
            ApiLevel.Read, true, false, true, false, Schema("{}"),
            _ => new(HttpMethods.Get, $"{B}/devices", QueryString.Empty)),

        new("get_device", "Device details",
            "Reads a device's Device object: name, vendor, model, firmware, protocol revision and services.",
            ApiLevel.Read, true, false, true, true, Schema($$"""{"device":{{Device}} }""", "device"),
            a => new(HttpMethods.Get, $"{B}/devices/{a.UInt("device")}", QueryString.Empty)),

        new("list_objects", "Objects of a device",
            "The device's object list, with each object's name unless names is false (faster on big devices).",
            ApiLevel.Read, true, false, true, true,
            Schema($$"""{"device":{{Device}},"names":{"type":"boolean","description":"Read each object's name, default true"} }""", "device"),
            a => new(HttpMethods.Get, $"{B}/devices/{a.UInt("device")}/objects", a.Bool("names") is { } n ? QueryString.Create("names", n ? "true" : "false") : QueryString.Empty)),

        new("read_properties", "Read all properties",
            "Reads every property of one object (ReadPropertyMultiple ALL, or one at a time when the device cannot).",
            ApiLevel.Read, true, false, true, true,
            Schema($$"""{"device":{{Device}},"object":{{Object}} }""", "device", "object"),
            a => new(HttpMethods.Get, $"{B}/devices/{a.UInt("device")}/objects/{a.Segment("object")}/properties", QueryString.Empty)),

        new("read_property", "Read a property",
            "Reads one property (ReadProperty). The value comes with its BACnet type; a BACnet error is reported as data.",
            ApiLevel.Read, true, false, true, true,
            Schema($$"""{"device":{{Device}},"object":{{Object}},"property":{{Property}},"index":{{Index}} }""", "device", "object", "property"),
            a => new(HttpMethods.Get, $"{B}/devices/{a.UInt("device")}/objects/{a.Segment("object")}/properties/{a.Segment("property")}", IndexQuery(a))),

        new("decode_frame", "Decode a frame",
            "Decodes a BACnet frame given as hex (BVLC, NPDU and APDU, or an MS/TP frame) into its fields. Nothing is sent.",
            ApiLevel.Read, true, false, true, false,
            Schema("""{"hex":{"type":"string","description":"The frame as hex, e.g. 810a0011…"} }""", "hex"),
            a => new(HttpMethods.Post, $"{B}/decode", QueryString.Empty, Body(new JsonObject { ["hex"] = a.String("hex") }))),

        new("get_job", "Job state",
            "A long operation's state, progress and result (discover returns its result directly unless it ran out of time).",
            ApiLevel.Read, true, false, true, false,
            Schema("""{"id":{"type":"string","description":"Job id, e.g. discover-3"} }""", "id"),
            a => new(HttpMethods.Get, $"{B}/jobs/{a.Segment("id")}", QueryString.Empty)),

        new("cancel_job", "Cancel a job",
            "Asks a running job to stop.",
            ApiLevel.Read, false, false, true, false,
            Schema("""{"id":{"type":"string","description":"Job id, e.g. discover-3"} }""", "id"),
            a => new(HttpMethods.Delete, $"{B}/jobs/{a.Segment("id")}", QueryString.Empty)),

        new("list_subscriptions", "COV subscriptions",
            "The COV subscriptions made through this API (not the window's own).",
            ApiLevel.Read, true, false, true, false, Schema("{}"),
            _ => new(HttpMethods.Get, $"{B}/subscriptions", QueryString.Empty)),

        new("write_property", "Write a property",
            "Writes a property (WriteProperty) on a live device: ask the person first. value is a number, text, true/false or null, in the CLI's text form (21.5, active, inactive, null); type forces a BACnet type (real, unsigned, enumerated …). Commandable values (present-value of outputs and values) need a priority, usually 8; relinquish takes it back.",
            ApiLevel.Write, false, true, true, true,
            Schema($$"""{"device":{{Device}},"object":{{Object}},"property":{{Property}},"value":{"description":"The value: number, string, boolean or null"},"type":{"type":"string","description":"BACnet type to send, when the value alone is ambiguous"},"priority":{"type":"integer","minimum":1,"maximum":16,"description":"Command priority 1-16"},"index":{{Index}} }""", "device", "object", "property", "value"),
            a => new(HttpMethods.Put, $"{B}/devices/{a.UInt("device")}/objects/{a.Segment("object")}/properties/{a.Segment("property")}", QueryString.Empty,
                Body(new JsonObject { ["value"] = a.Required("value"), ["type"] = a.OptionalString("type"), ["priority"] = a.Int("priority"), ["index"] = a.Int("index") }))),

        new("relinquish", "Relinquish a priority",
            "Writes null at a priority, so a lower priority (or the relinquish default) takes over: ask the person first.",
            ApiLevel.Write, false, true, true, true,
            Schema($$"""{"device":{{Device}},"object":{{Object}},"property":{{Property}},"priority":{"type":"integer","minimum":1,"maximum":16,"description":"The priority to release"},"index":{{Index}} }""", "device", "object", "priority"),
            a => new(HttpMethods.Delete, $"{B}/devices/{a.UInt("device")}/objects/{a.Segment("object")}/properties/{a.OptionalSegment("property") ?? "present-value"}",
                RelinquishQuery(a))),

        new("subscribe_cov", "Subscribe to COV",
            "Asks the device to report changes of an object (SubscribeCOV) or one property (SubscribeCOVProperty, with an optional increment). This adds an entry to the device's subscription list; it is renewed until unsubscribe_cov or disconnect. Notifications go to the API's event stream.",
            ApiLevel.Write, false, false, false, true,
            Schema($$"""{"device":{{Device}},"object":{{Object}},"property":{{Property}},"index":{{Index}},"increment":{"type":"number","description":"COV increment (with property)"},"lifetime":{"type":"integer","minimum":1,"maximum":28800,"description":"Seconds, default 300 (renewed)"},"confirmed":{"type":"boolean","description":"Confirmed notifications"} }""", "device", "object"),
            a => new(HttpMethods.Post, $"{B}/subscriptions", QueryString.Empty, Body(new JsonObject
            {
                ["device"] = a.UInt("device"),
                ["object"] = a.String("object"),
                ["property"] = a.OptionalString("property"),
                ["index"] = a.Int("index"),
                ["increment"] = a.Number("increment"),
                ["lifetime"] = a.Int("lifetime"),
                ["confirmed"] = a.Bool("confirmed"),
            }))),

        new("unsubscribe_cov", "Cancel a COV subscription",
            "Cancels a subscription made through this API (its id from subscribe_cov or list_subscriptions).",
            ApiLevel.Write, false, false, true, true,
            Schema("""{"id":{"type":"integer","minimum":0,"description":"Subscription id"} }""", "id"),
            a => new(HttpMethods.Delete, $"{B}/subscriptions/{a.UInt("id")}", QueryString.Empty)),

        new("device_communication_control", "DeviceCommunicationControl",
            "Enables or disables a device's communication (DCC). Disabling silences it for the given minutes, which are required so it comes back by itself. Device control: ask the person first, then send confirm: true.",
            ApiLevel.DeviceControl, false, true, false, true,
            Schema($$"""{"device":{{Device}},"state":{"type":"string","enum":["enable","disable","disable-initiation"]},"minutes":{"type":"integer","minimum":1,"maximum":65535,"description":"Required to disable"},"password":{"type":"string","description":"The device's DCC password, if it has one"},"confirm":{"type":"boolean","const":true,"description":"Must be true: the person agreed"} }""", "device", "state", "confirm"),
            a => new(HttpMethods.Post, $"{B}/devices/{a.UInt("device")}/communication-control", QueryString.Empty,
                Body(new JsonObject { ["state"] = a.String("state"), ["minutes"] = a.Int("minutes"), ["password"] = a.OptionalString("password"), ["confirm"] = a.Bool("confirm") ?? false }))),

        new("reinitialize_device", "ReinitializeDevice",
            "Restarts a device (coldstart, warmstart) or applies pending changes (activate-changes). Device control: ask the person first, then send confirm: true.",
            ApiLevel.DeviceControl, false, true, false, true,
            Schema($$"""{"device":{{Device}},"state":{"type":"string","enum":["coldstart","warmstart","activate-changes"]},"password":{"type":"string","description":"The device's password, if it has one"},"confirm":{"type":"boolean","const":true,"description":"Must be true: the person agreed"} }""", "device", "state", "confirm"),
            a => new(HttpMethods.Post, $"{B}/devices/{a.UInt("device")}/reinitialize", QueryString.Empty,
                Body(new JsonObject { ["state"] = a.String("state"), ["password"] = a.OptionalString("password"), ["confirm"] = a.Bool("confirm") ?? false }))),
    ];

    public static McpTool? Find(string name) => All.FirstOrDefault(t => t.Name == name);

    /// <summary>The tools the level allows, as tools/list describes them.</summary>
    public static JsonArray List(ApiLevel level) => [.. All.Where(t => t.Level <= level).Select(Describe)];

    private static JsonObject Describe(McpTool t) => new()
    {
        ["name"] = t.Name,
        ["title"] = t.Title,
        ["description"] = t.Description,
        ["inputSchema"] = JsonNode.Parse(t.Schema),
        ["annotations"] = new JsonObject
        {
            ["title"] = t.Title,
            ["readOnlyHint"] = t.ReadOnly,
            ["destructiveHint"] = t.Destructive,
            ["idempotentHint"] = t.Idempotent,
            ["openWorldHint"] = t.OpenWorld,
        },
    };

    private static string Schema(string properties, params string[] required) =>
        $$"""{"type":"object","properties":{{properties}}{{(required.Length > 0 ? ",\"required\":" + JsonSerializer.Serialize(required) : "")}},"additionalProperties":false}""";

    private static string Body(JsonObject body)
    {
        // Unset arguments are left out; a value of null is kept (it is what relinquishing writes).
        foreach (var key in body.Where(p => p.Value is null && p.Key != "value").Select(p => p.Key).ToList())
        {
            body.Remove(key);
        }

        return body.ToJsonString(McpServer.Plain);
    }

    private static QueryString RelinquishQuery(McpArgs a)
    {
        var query = QueryString.Create("priority", a.UInt("priority").ToString(CultureInfo.InvariantCulture));
        return a.Int("index") is { } i ? query.Add("index", i.ToString(CultureInfo.InvariantCulture)) : query;
    }

    private static QueryString IndexQuery(McpArgs a) => a.Int("index") is { } i ? QueryString.Create("index", i.ToString(CultureInfo.InvariantCulture)) : QueryString.Empty;
}

/// <summary>A tool's arguments, checked on the way in (wrong ones become the tool's error, for the assistant to fix).</summary>
internal sealed class McpArgs(JsonObject args)
{
    public JsonNode? Required(string name) => args.TryGetPropertyValue(name, out var v) ? v?.DeepClone() : throw new ArgumentException($"{name} is required.");

    public string String(string name) => OptionalString(name) ?? throw new ArgumentException($"{name} is required.");

    public string? OptionalString(string name) => args[name] switch
    {
        null => null,
        JsonValue v when v.GetValueKind() == JsonValueKind.String => (string)v!,
        JsonValue v when v.GetValueKind() == JsonValueKind.Number => v.ToJsonString(),
        _ => throw new ArgumentException($"{name} must be text."),
    };

    /// <summary>A path segment, escaped: text without '/', '?', '#' or '\\', so it cannot reach another route.</summary>
    public string Segment(string name) => OptionalSegment(name) ?? throw new ArgumentException($"{name} is required.");

    public string? OptionalSegment(string name)
    {
        var s = OptionalString(name)?.Trim();
        if (s is not null && (s.Length == 0 || s.IndexOfAny(['/', '?', '#', '\\']) >= 0))
        {
            throw new ArgumentException($"{name} '{s}' is not valid.");
        }

        return s is null ? null : Uri.EscapeDataString(s);
    }

    public uint UInt(string name) => Int(name) is { } v
        ? v >= 0 && v <= uint.MaxValue ? (uint)v : throw new ArgumentException($"{name} must not be negative.")
        : throw new ArgumentException($"{name} is required.");

    public long? Int(string name) => args[name] switch
    {
        null => null,
        JsonValue v when v.TryGetValue<long>(out var l) => l,
        JsonValue v when v.TryGetValue<double>(out var d) && d == Math.Floor(d) && Math.Abs(d) < 1e15 => (long)d,
        JsonValue v when v.GetValueKind() == JsonValueKind.String && long.TryParse((string)v!, NumberStyles.Integer, CultureInfo.InvariantCulture, out var p) => p,
        _ => throw new ArgumentException($"{name} must be a whole number."),
    };

    public double? Number(string name) => args[name] switch
    {
        null => null,
        JsonValue v when v.TryGetValue<double>(out var d) => d,
        JsonValue v when v.GetValueKind() == JsonValueKind.String && double.TryParse((string)v!, NumberStyles.Float, CultureInfo.InvariantCulture, out var p) => p,
        _ => throw new ArgumentException($"{name} must be a number."),
    };

    public bool? Bool(string name) => args[name] switch
    {
        null => null,
        JsonValue v when v.GetValueKind() is JsonValueKind.True or JsonValueKind.False => v.GetValue<bool>(),
        _ => throw new ArgumentException($"{name} must be true or false."),
    };
}
