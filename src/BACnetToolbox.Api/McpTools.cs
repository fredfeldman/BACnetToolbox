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
            Schema("""{"low":{"type":"integer","minimum":0,"maximum":4194303,"description":"Lowest instance (with high)"},"high":{"type":"integer","minimum":0,"maximum":4194303,"description":"Highest instance (with low)"},"seconds":{"type":"number","exclusiveMinimum":0,"maximum":300,"description":"How long to listen, default 3"},"address":{"type":"string","description":"Send the Who-Is to this address only instead of broadcasting"},"network":{"type":"integer","minimum":1,"maximum":65535,"description":"Ask the devices on this network behind a router (65535: every network); with address, through the router at that address"} }"""),
            a => new(HttpMethods.Post, $"{B}/discover", QueryString.Empty, Body(new JsonObject { ["low"] = a.Int("low"), ["high"] = a.Int("high"), ["seconds"] = a.Number("seconds"), ["address"] = a.OptionalString("address"), ["network"] = a.Int("network") }))),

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

        new("who_has", "Find an object (Who-Has)",
            "Asks which devices have an object, by identifier or by name (Who-Has), and listens for I-Have. Broadcast unless address is given. Waits for the result.",
            ApiLevel.Read, true, false, true, true,
            Schema("""{"object":{"type":"string","description":"Object identifier, e.g. av:1 (or give name)"},"name":{"type":"string","description":"Object name, exactly (or give object)"},"low":{"type":"integer","minimum":0,"maximum":4194303,"description":"Lowest device instance (with high)"},"high":{"type":"integer","minimum":0,"maximum":4194303,"description":"Highest device instance (with low)"},"seconds":{"type":"number","exclusiveMinimum":0,"maximum":60,"description":"How long to listen, default 3"},"address":{"type":"string","description":"Send the Who-Has to this address only instead of broadcasting"} }"""),
            a => new(HttpMethods.Post, $"{B}/who-has", QueryString.Empty, Body(new JsonObject { ["object"] = a.OptionalString("object"), ["name"] = a.OptionalString("name"), ["low"] = a.Int("low"), ["high"] = a.Int("high"), ["seconds"] = a.Number("seconds"), ["address"] = a.OptionalString("address") }))),

        new("read_range", "Read a list by range (ReadRange)",
            "Reads a list property, usually a trend log's log-buffer, with ReadRange: the whole list, or count items from a position, a sequence number or a time (ISO 8601). A negative count reads backwards.",
            ApiLevel.Read, true, false, true, true,
            Schema($$"""{"device":{{Device}},"object":{{Object}},"property":{"type":"string","description":"List property, default log-buffer"},"position":{"type":"integer","minimum":1,"description":"Start at this position (1 = first)"},"sequence":{"type":"integer","minimum":0,"description":"Start at this sequence number"},"time":{"type":"string","description":"Start at this time, e.g. 2030-01-02T03:00:00"},"count":{"type":"integer","minimum":-32767,"maximum":32767,"description":"Items to read (with a start), default 100"},"index":{{Index}} }""", "device", "object"),
            a => new(HttpMethods.Get, $"{B}/devices/{a.UInt("device")}/objects/{a.Segment("object")}/properties/{a.OptionalSegment("property") ?? "log-buffer"}/range", RangeQuery(a))),

        new("listen_who_am_i", "Listen for new devices (Who-Am-I)",
            "Listens for Who-Am-I from devices that have no instance yet; returns each one's address, vendor, model and serial number. Nothing is sent. Waits for the result.",
            ApiLevel.Read, true, false, true, true,
            Schema("""{"seconds":{"type":"number","exclusiveMinimum":0,"maximum":60,"description":"How long to listen, default 10"} }"""),
            a => new(HttpMethods.Post, $"{B}/who-am-i", QueryString.Empty, Body(new JsonObject { ["seconds"] = a.Number("seconds") }))),

        new("list_audit_logs", "Audit Logs of a device",
            "The device's Audit Log objects, with their names. Use one as log in query_audit_log.",
            ApiLevel.Read, true, false, true, true, Schema($$"""{"device":{{Device}} }""", "device"),
            a => new(HttpMethods.Get, $"{B}/devices/{a.UInt("device")}/audit-logs", QueryString.Empty)),

        new("query_audit_log", "Query an audit log (AuditLogQuery)",
            "Reads who changed what in a device from its Audit Log (AuditLogQuery). By target (default): changes made to the device, narrowed by object, property, priority. By source: give source_device or source_address for changes that device or address asked for. Filter by operations (write, create, delete, device-reset, …) and successful. Records come oldest first with their result; a failed one has failed: true. When complete is false, call again with start = next.",
            ApiLevel.Read, true, false, true, true,
            Schema($$"""{"device":{{Device}},"log":{"type":"string","description":"Audit Log object, e.g. al:1; default the device's first"},"target":{"type":"integer","minimum":0,"maximum":4194303,"description":"Device acted on (by target), default device"},"object":{"type":"string","description":"Only this object, e.g. av:1"},"property":{"type":"string","description":"Only this property (by target)"},"priority":{"type":"integer","minimum":1,"maximum":16,"description":"Only this priority (by target)"},"source_device":{"type":"integer","minimum":0,"maximum":4194303,"description":"Query by source: the device that asked for the changes"},"source_address":{"type":"string","description":"Query by source: the address that asked, e.g. 192.168.1.20:47808"},"operations":{"type":"array","items":{"type":"string"},"description":"Only these operations, e.g. [\"write\",\"create\"]"},"successful":{"type":"boolean","description":"Only changes that succeeded"},"start":{"type":"integer","minimum":0,"description":"Start at this sequence number (next from the previous call)"},"count":{"type":"integer","minimum":1,"maximum":1000,"description":"Records to read, default 100"} }""", "device"),
            a => new(HttpMethods.Post, $"{B}/devices/{a.UInt("device")}/audit-logs/query", QueryString.Empty, Body(new JsonObject
            {
                ["log"] = a.OptionalString("log"),
                ["target"] = a.Int("target"),
                ["object"] = a.OptionalString("object"),
                ["property"] = a.OptionalString("property"),
                ["priority"] = a.Int("priority"),
                ["sourceDevice"] = a.Int("source_device"),
                ["sourceAddress"] = a.OptionalString("source_address"),
                ["operations"] = a.Optional("operations"),
                ["successful"] = a.Bool("successful"),
                ["start"] = a.Int("start"),
                ["count"] = a.Int("count"),
            }))),

        new("listen_audit_notifications", "Listen for audit notifications",
            "Listens for audit notifications that devices send to this PC (confirmed ones are acknowledged); returns each one's sender, operation, target, value and result. Nothing else is sent. Waits for the result.",
            ApiLevel.Read, true, false, true, true,
            Schema("""{"seconds":{"type":"number","exclusiveMinimum":0,"maximum":60,"description":"How long to listen, default 10"} }"""),
            a => new(HttpMethods.Post, $"{B}/audit-notifications/listen", QueryString.Empty, Body(new JsonObject { ["seconds"] = a.Number("seconds") }))),

        new("get_events", "Active and unacknowledged events",
            "Objects in a device with an active or unacknowledged event (GetEventInformation, every page): state, since when, priority, and which transitions (to-offnormal, to-fault, to-normal) are still unacknowledged.",
            ApiLevel.Read, true, false, true, true, Schema($$"""{"device":{{Device}} }""", "device"),
            a => new(HttpMethods.Get, $"{B}/devices/{a.UInt("device")}/events", QueryString.Empty)),

        new("get_alarm_summary", "Alarm summary",
            "Objects in an alarm state (GetAlarmSummary), for older devices without GetEventInformation.",
            ApiLevel.Read, true, false, true, true, Schema($$"""{"device":{{Device}} }""", "device"),
            a => new(HttpMethods.Get, $"{B}/devices/{a.UInt("device")}/alarm-summary", QueryString.Empty)),

        new("list_enrollments", "Objects enrolled for events",
            "Every object enrolled for event reporting, in any state (GetEnrollmentSummary), with optional filters.",
            ApiLevel.Read, true, false, true, true,
            Schema($$"""{"device":{{Device}},"acknowledgment":{"type":"string","enum":["all","acked","not-acked"]},"state":{"type":"string","enum":["offnormal","fault","normal","active","all"]},"event_type":{"type":"string","description":"e.g. out-of-range, change-of-state"},"priority_low":{"type":"integer","minimum":0,"maximum":255},"priority_high":{"type":"integer","minimum":0,"maximum":255},"notification_class":{"type":"integer","minimum":0},"recipient_device":{"type":"integer","minimum":0,"maximum":4194303,"description":"Only objects whose class sends to this device (with process)"},"recipient_address":{"type":"string","description":"Only objects whose class sends to this address (with process)"},"process":{"type":"integer","minimum":0,"description":"The recipient's process id"} }""", "device"),
            a => new(HttpMethods.Post, $"{B}/devices/{a.UInt("device")}/enrollments", QueryString.Empty, Body(new JsonObject
            {
                ["acknowledgment"] = a.OptionalString("acknowledgment"),
                ["state"] = a.OptionalString("state"),
                ["eventType"] = a.OptionalString("event_type"),
                ["priorityLow"] = a.Int("priority_low"),
                ["priorityHigh"] = a.Int("priority_high"),
                ["notificationClass"] = a.Int("notification_class"),
                ["recipientDevice"] = a.Int("recipient_device"),
                ["recipientAddress"] = a.OptionalString("recipient_address"),
                ["process"] = a.Int("process"),
            }))),

        new("get_enrollment", "Event Enrollment details",
            "An Event Enrollment object's algorithm (Event_Parameters), the property it monitors, its event state and reliability.",
            ApiLevel.Read, true, false, true, true,
            Schema($$"""{"device":{{Device}},"object":{"type":"string","description":"The Event Enrollment, e.g. ee:1"} }""", "device", "object"),
            a => new(HttpMethods.Get, $"{B}/devices/{a.UInt("device")}/enrollments/{a.Segment("object")}", QueryString.Empty)),

        new("get_schedule", "Read a schedule",
            "A Schedule object's weekly schedule (Monday first: times and values), exceptions (date, range, week-n-day or calendar, priority, times), default, effective period, present value and value type.",
            ApiLevel.Read, true, false, true, true,
            Schema($$"""{"device":{{Device}},"object":{"type":"string","description":"The Schedule, e.g. sch:1"} }""", "device", "object"),
            a => new(HttpMethods.Get, $"{B}/devices/{a.UInt("device")}/schedules/{a.Segment("object")}", QueryString.Empty)),

        new("get_calendar", "Read a calendar",
            "A Calendar object's dates (single dates, ranges and week-n-day patterns) and whether today is one of them.",
            ApiLevel.Read, true, false, true, true,
            Schema($$"""{"device":{{Device}},"object":{"type":"string","description":"The Calendar, e.g. cal:1"} }""", "device", "object"),
            a => new(HttpMethods.Get, $"{B}/devices/{a.UInt("device")}/calendars/{a.Segment("object")}", QueryString.Empty)),

        new("get_trend_log", "Read trend log records",
            "Records from a Trend Log's buffer, oldest first: time stamp (the device's local time), value, status flags. Use newest=true for the latest ones; keep count small unless the person needs more.",
            ApiLevel.Read, true, false, true, true,
            Schema($$"""{"device":{{Device}},"object":{"type":"string","description":"The Trend Log, e.g. tl:1"},"count":{"type":"integer","minimum":1,"maximum":100000,"description":"Default 1000"},"newest":{"type":"boolean","description":"The last count records instead of the first"},"format":{"type":"string","enum":["json","csv"]} }""", "device", "object"),
            a => new(HttpMethods.Get, $"{B}/devices/{a.UInt("device")}/trend-logs/{a.Segment("object")}/records", Query(("count", a.Int("count")?.ToString(CultureInfo.InvariantCulture)), ("newest", a.Bool("newest") is { } n ? (n ? "true" : "false") : null), ("format", a.OptionalString("format"))))),

        new("set_weekly_schedule", "Replace a schedule's week",
            "Replaces a Schedule's whole Weekly_Schedule: 7 days, Monday first, each with its times and values (get_schedule first and change what the person asked for). The device runs it at once: ask the person first, and show the old and new week.",
            ApiLevel.Write, false, true, true, true,
            Schema($$"""{"device":{{Device}},"object":{"type":"string","description":"The Schedule, e.g. sch:1"},"weekly":{"type":"array","minItems":7,"maxItems":7,"items":{"type":"object","properties":{"day":{"type":"string","enum":["monday","tuesday","wednesday","thursday","friday","saturday","sunday"]},"entries":{"type":"array","items":{"type":"object","properties":{"time":{"type":"string","description":"HH:mm"},"value":{"description":"A number, true/false, text such as active, or null to relinquish"} },"required":["time","value"]} } } } },"value_type":{"type":"string","description":"Only to override the schedule's own type"} }""", "device", "object", "weekly"),
            a => new(HttpMethods.Put, $"{B}/devices/{a.UInt("device")}/schedules/{a.Segment("object")}/weekly", QueryString.Empty,
                Body(new JsonObject { ["weekly"] = a.Required("weekly"), ["valueType"] = a.OptionalString("value_type") }))),

        new("set_schedule_exceptions", "Replace a schedule's exceptions",
            "Replaces a Schedule's whole Exception_Schedule (holidays and other special days): each a date, a range, a week-n-day pattern or a Calendar, a priority 1-16 and its times. An empty list removes them all. get_schedule first; ask the person first.",
            ApiLevel.Write, false, true, true, true,
            Schema($$"""{"device":{{Device}},"object":{"type":"string","description":"The Schedule, e.g. sch:1"},"exceptions":{"type":"array","items":{"type":"object","properties":{"date":{"type":"string","description":"yyyy-MM-dd, or a pattern with * such as *-12-25"},"from":{"type":"string"},"to":{"type":"string"},"weekNDay":{"type":"object","properties":{"month":{"type":"integer"},"week":{"type":"integer"},"day":{"type":"integer"} },"description":"month 1-12 (13 odd, 14 even), week 1-5 (6 = last 7 days), day 1 Monday-7; 255 any"},"calendar":{"type":"string","description":"A Calendar, e.g. cal:1, instead of a date"},"priority":{"type":"integer","minimum":1,"maximum":16},"entries":{"type":"array","items":{"type":"object","properties":{"time":{"type":"string","description":"HH:mm"},"value":{"description":"A number, true/false, text such as active, or null to relinquish"} },"required":["time","value"]} } } } },"value_type":{"type":"string"} }""", "device", "object", "exceptions"),
            a => new(HttpMethods.Put, $"{B}/devices/{a.UInt("device")}/schedules/{a.Segment("object")}/exceptions", QueryString.Empty,
                Body(new JsonObject { ["exceptions"] = a.Required("exceptions"), ["valueType"] = a.OptionalString("value_type") }))),

        new("set_calendar_dates", "Replace a calendar's dates",
            "Replaces a Calendar's whole Date_List: dates, ranges and week-n-day patterns. Schedules that use the calendar follow it at once. get_calendar first and keep the dates the person did not ask to change; ask the person first.",
            ApiLevel.Write, false, true, true, true,
            Schema($$"""{"device":{{Device}},"object":{"type":"string","description":"The Calendar, e.g. cal:1"},"dates":{"type":"array","items":{"type":"object","properties":{"date":{"type":"string","description":"yyyy-MM-dd, or a pattern with * such as *-12-25"},"from":{"type":"string"},"to":{"type":"string"},"weekNDay":{"type":"object","properties":{"month":{"type":"integer"},"week":{"type":"integer"},"day":{"type":"integer"} },"description":"month 1-12 (13 odd, 14 even), week 1-5 (6 = last 7 days), day 1 Monday-7; 255 any"} } } } }""", "device", "object", "dates"),
            a => new(HttpMethods.Put, $"{B}/devices/{a.UInt("device")}/calendars/{a.Segment("object")}/dates", QueryString.Empty,
                Body(new JsonObject { ["dates"] = a.Required("dates") }))),

        new("list_files", "List a device's files",
            "A device's File objects: name, stream or record access, size, File_Type, read-only, archive, modification date, and which are configuration files (backed up and restored).",
            ApiLevel.Read, true, false, true, true,
            Schema($$"""{"device":{{Device}} }""", "device"),
            a => new(HttpMethods.Get, $"{B}/devices/{a.UInt("device")}/files", QueryString.Empty)),

        new("read_file", "Read a file",
            "Reads a File object's whole contents (AtomicReadFile in chunks): base64, and the text when it is text. Large files take a while on MS/TP.",
            ApiLevel.Read, true, false, true, true,
            Schema($$"""{"device":{{Device}},"object":{"type":"string","description":"The File object, e.g. file:1"} }""", "device", "object"),
            a => new(HttpMethods.Get, $"{B}/devices/{a.UInt("device")}/files/{a.Segment("object")}", QueryString.Empty)),

        new("backup_device", "Back up a device",
            "Backs up a device's configuration files as a job: ReinitializeDevice start-backup (many devices pause their control program until it ends), read each file, end-backup. The job's result is the backup (the same JSON bactb backup saves). Device control: ask the person first, then send confirm: true.",
            ApiLevel.DeviceControl, false, false, false, true,
            Schema($$"""{"device":{{Device}},"password":{"type":"string","description":"The device's Reinitialize password, if it has one"},"confirm":{"type":"boolean","const":true,"description":"Required: the person has agreed"} }""", "device", "confirm"),
            a => new(HttpMethods.Post, $"{B}/devices/{a.UInt("device")}/backup", QueryString.Empty,
                Body(new JsonObject { ["password"] = a.OptionalString("password"), ["confirm"] = a.Bool("confirm") ?? false }))),

        new("write_file", "Replace a file's contents",
            "Replaces a File object's whole contents, as a job (follow it with get_job). Give exactly one of text, data (base64) or records (base64 each, for a record-access file). It can be configuration or firmware, and stopping half way leaves half a file: read_file first and keep the old contents. Device control: ask the person first, then send confirm: true.",
            ApiLevel.DeviceControl, false, true, true, true,
            Schema($$"""{"device":{{Device}},"object":{"type":"string","description":"The File object, e.g. file:1"},"text":{"type":"string"},"data":{"type":"string","description":"base64"},"records":{"type":"array","items":{"type":"string"},"description":"base64 records"},"confirm":{"type":"boolean","const":true,"description":"Must be true: the person agreed"} }""", "device", "object", "confirm"),
            a => new(HttpMethods.Put, $"{B}/devices/{a.UInt("device")}/files/{a.Segment("object")}", QueryString.Empty,
                Body(new JsonObject { ["text"] = a.Optional("text"), ["data"] = a.Optional("data"), ["records"] = a.Optional("records"), ["confirm"] = a.Bool("confirm") ?? false }))),

        new("restore_device", "Restore a device from a backup",
            "Restores a device's configuration files as a job: ReinitializeDevice start-restore, write each file, end-restore (abort-restore if a write fails). Give backup_job, the id of a finished backup_device job, or the backup JSON itself. Replaces the device's configuration and may restart it. Device control: ask the person first, then send confirm: true.",
            ApiLevel.DeviceControl, false, true, false, true,
            Schema($$"""{"device":{{Device}},"backup_job":{"type":"string","description":"e.g. backup-3"},"backup":{"type":"object","description":"The backup JSON, instead of backup_job"},"password":{"type":"string","description":"The device's Reinitialize password, if it has one"},"other_device":{"type":"boolean","description":"true to restore a backup taken from another device; only when the person asked for exactly that"},"confirm":{"type":"boolean","const":true,"description":"Must be true: the person agreed"} }""", "device", "confirm"),
            a => new(HttpMethods.Post, $"{B}/devices/{a.UInt("device")}/restore", QueryString.Empty,
                Body(new JsonObject { ["backupJob"] = a.OptionalString("backup_job"), ["backup"] = a.Optional("backup"), ["password"] = a.OptionalString("password"), ["otherDevice"] = a.Bool("other_device"), ["confirm"] = a.Bool("confirm") ?? false }))),

        new("run_compliance_check", "Check a device against the standard",
            "Runs the compliance check as a job (follow it with get_job): required properties and datatypes, error codes, claimed services, Who-Is ranges, and optionally its EPICS or EDE. The job's result has passed, the counts and each check. Without write_tests and dcc_test it changes nothing, but it probes services with an object that does not exist. write_tests commands one value object at a free priority and relinquishes it; dcc_test silences the device for a moment. Those two are device control: ask the person first, then send confirm: true. Other requests to the device wait until the run ends.",
            ApiLevel.Write, false, false, true, true,
            Schema($$"""{"device":{{Device}},"write_tests":{"type":"boolean"},"dcc_test":{"type":"boolean"},"password":{"type":"string","description":"The device's DCC password, if it has one"},"test_object":{"type":"string","description":"The object write_tests may change, e.g. av:5; default the first free value object, never an output"},"max_objects":{"type":"integer"},"pics":{"type":"string","description":"Text of an EPICS file to compare"},"ede":{"type":"string","description":"Text of an EDE point list to compare"},"confirm":{"type":"boolean","description":"true when the person agreed to write_tests or dcc_test"} }""", "device"),
            a => new(HttpMethods.Post, $"{B}/devices/{a.UInt("device")}/compliance", QueryString.Empty,
                Body(new JsonObject { ["writeTests"] = a.Bool("write_tests") ?? false, ["dccTest"] = a.Bool("dcc_test") ?? false, ["password"] = a.OptionalString("password"), ["testObject"] = a.OptionalString("test_object"), ["maxObjects"] = a.Int("max_objects"), ["pics"] = a.OptionalString("pics"), ["ede"] = a.OptionalString("ede"), ["confirm"] = a.Bool("confirm") ?? false }))),

        new("run_test_sequence", "Run a test sequence",
            "Runs steps against a device as a job (follow it with get_job). Steps: {\"read\":\"av:1 pv\",\"expect\":{\"value\":21.5,\"tolerance\":0.2},\"within\":\"2s\",\"save\":\"name\"}; expect may also be min, max, error, reject, abort or timeout; {\"write\":\"av:2 pv\",\"value\":22,\"priority\":8}; {\"waitCov\":\"av:2\",\"timeout\":\"10s\"}; {\"wait\":\"1s\"}; {\"repeat\":3,\"steps\":[...]}; {\"set\":{...}}. Use ${name} for variables. waitCov needs the write level. Write steps are device control and nothing relinquishes them unless a step writes null: ask the person first, then send confirm: true.",
            ApiLevel.Read, false, true, false, true,
            Schema($$"""{"device":{{Device}},"sequence":{"type":"object","description":"{name, variables, stopOnFail, steps}"},"yaml":{"type":"string","description":"The sequence as YAML, instead of sequence"},"variables":{"type":"object","description":"Override the sequence's variables"},"confirm":{"type":"boolean","description":"true when the person agreed to the write steps"} }""", "device"),
            a => new(HttpMethods.Post, $"{B}/devices/{a.UInt("device")}/test-sequence", QueryString.Empty,
                Body(new JsonObject { ["sequence"] = a.Optional("sequence"), ["yaml"] = a.OptionalString("yaml"), ["variables"] = a.Optional("variables"), ["confirm"] = a.Bool("confirm") ?? false }))),

        new("list_simulators", "List simulated devices",
            "The simulated devices this API started: id, device instance, address, requests served, faults injected and COV subscriptions.",
            ApiLevel.Read, true, false, true, false,
            Schema("{}"),
            a => new(HttpMethods.Get, $"{B}/simulators", QueryString.Empty)),

        new("get_simulator", "A simulated device",
            "One simulated device with its fault rules and its last 50 log lines (faults fired, COV subscriptions, restarts).",
            ApiLevel.Read, true, false, true, false,
            Schema("""{"id":{"type":"string","description":"Simulator id from start_simulator or list_simulators, e.g. sim-1"}}""", "id"),
            a => new(HttpMethods.Get, $"{B}/simulators/{a.Segment("id")}", QueryString.Empty)),

        new("start_simulator", "Start a simulated device",
            "Starts a simulated BACnet device on B/IP to test against: working priority arrays, COV, trend logs, alarms and fault injection. On interface 127.0.0.1 it is reachable from this PC only and needs the read level; on any other interface it answers devices and BMS front ends on that network, which needs device control and confirm: ask the person first. Port 0 (default) picks a free port: discover it with address set to the simulator's address. It answers Who-Is to the asker unless iam_to_asker is false.",
            ApiLevel.Read, false, false, false, false,
            Schema($$"""{"interface":{"type":"string","description":"127.0.0.1 for this PC only, or one of list_networks' addresses"},"port":{"type":"integer","minimum":0,"maximum":65535,"description":"UDP port; 0 (default) a free one"},"instance":{{Device}},"name":{"type":"string"},"objects":{"type":"string","description":"Objects as type:count, e.g. ai:2,av:2,bv:1; also sch, cal, file, nc (alarms) and ee. Default ai:2,av:2,bi:1,bv:1,msv:1"},"profile":{"type":"object","description":"A simulator profile's JSON (bactb sim --save), instead of objects"},"emulation":{"type":"object","description":"A device profile (.bacdev.json from bactb clone or learn) to emulate a real device, instead of objects; never with a script"},"replay":{"type":"string","enum":["off","first","only"],"description":"With emulation: answer recorded requests with their recorded replies"},"faults":{"type":"array","items":{"type":"string"},"description":"Fault rules, e.g. service=read-property object=av:1 error=property:unknown-property every=3"},"ip_faults":{"type":"string","description":"B/IP faults: bad-length=N, forwarded-bad-origin=N, nak"},"iam_to_asker":{"type":"boolean","description":"Answer Who-Is to the asker (default true)"},"confirm":{"type":"boolean","description":"true when the person agreed; needed only for a simulator on an interface other than loopback"} }""", "interface"),
            a => new(HttpMethods.Post, $"{B}/simulators", QueryString.Empty,
                Body(new JsonObject { ["interface"] = a.String("interface"), ["port"] = a.Int("port"), ["instance"] = a.Int("instance"), ["name"] = a.OptionalString("name"), ["objects"] = a.OptionalString("objects"), ["profile"] = a.Optional("profile"), ["emulation"] = a.Optional("emulation"), ["replay"] = a.OptionalString("replay"), ["faults"] = a.Optional("faults"), ["ipFaults"] = a.OptionalString("ip_faults"), ["iamToAsker"] = a.Bool("iam_to_asker"), ["confirm"] = a.Bool("confirm") ?? false }))),

        new("set_simulator_faults", "Change a simulated device's faults",
            "Replaces what is given: the request fault rules (an empty list removes them), the B/IP faults, off line (no answers at all), and the Max_APDU or segmentation it announces in I-Am (iam_max_apdu 0: the real one).",
            ApiLevel.Read, false, false, true, false,
            Schema($$"""{"id":{"type":"string","description":"Simulator id from start_simulator or list_simulators, e.g. sim-1"},"faults":{"type":"array","items":{"type":"string"},"description":"Fault rules, e.g. service=read-property error=device:operational-problem chance=0.2"},"ip_faults":{"type":"string"},"offline":{"type":"boolean"},"iam_max_apdu":{"type":"integer"},"iam_segmentation":{"type":"string","description":"e.g. no-segmentation"},"confirm":{"type":"boolean","description":"true when the person agreed; needed only for a simulator on an interface other than loopback"} }""", "id"),
            a => new(HttpMethods.Put, $"{B}/simulators/{a.Segment("id")}/faults", QueryString.Empty,
                Body(new JsonObject { ["faults"] = a.Optional("faults"), ["ipFaults"] = a.OptionalString("ip_faults"), ["offline"] = a.Bool("offline"), ["iamMaxApdu"] = a.Int("iam_max_apdu"), ["iamSegmentation"] = a.OptionalString("iam_segmentation"), ["confirm"] = a.Bool("confirm") ?? false }))),

        new("set_simulator_value", "Set a value inside a simulated device",
            "Sets a property inside the simulator, as its own program would, not over the network: a reading, a status, a point into alarm. Setting present-value stops the object following its function (sine, ramp). Present_Value of a commandable object sets Relinquish_Default.",
            ApiLevel.Read, false, false, true, false,
            Schema($$"""{"id":{"type":"string","description":"Simulator id from start_simulator or list_simulators, e.g. sim-1"},"object":{{Object}},"property":{{Property}},"value":{"description":"The value: number, string, boolean or null"},"type":{"type":"string"},"confirm":{"type":"boolean","description":"true when the person agreed; needed only for a simulator on an interface other than loopback"} }""", "id", "object", "property", "value"),
            a => new(HttpMethods.Put, $"{B}/simulators/{a.Segment("id")}/objects/{a.Segment("object")}/properties/{a.Segment("property")}", QueryString.Empty,
                Body(new JsonObject { ["value"] = a.Required("value"), ["type"] = a.OptionalString("type"), ["confirm"] = a.Bool("confirm") ?? false }))),

        new("stop_simulator", "Stop a simulated device",
            "Stops a simulated device this API started; it stops answering at once.",
            ApiLevel.Read, false, false, true, false,
            Schema($$"""{"id":{"type":"string","description":"Simulator id from start_simulator or list_simulators, e.g. sim-1"},"confirm":{"type":"boolean","description":"true when the person agreed; needed only for a simulator on an interface other than loopback"} }""", "id"),
            a => new(HttpMethods.Delete, $"{B}/simulators/{a.Segment("id")}", QueryString.Create("confirm", a.Bool("confirm") == true ? "true" : "false"))),

        new("list_sites", "List emulated sites",
            "The emulated sites this API started: routers with their addresses, and each device with its requests served.",
            ApiLevel.Read, true, false, true, false,
            Schema("{}"),
            a => new(HttpMethods.Get, $"{B}/sites", QueryString.Empty)),

        new("get_site", "An emulated site",
            "One emulated site with its routers, devices and last 50 log lines.",
            ApiLevel.Read, true, false, true, false,
            Schema("""{"id":{"type":"string","description":"Site id from start_site or list_sites, e.g. site-1"}}""", "id"),
            a => new(HttpMethods.Get, $"{B}/sites/{a.Segment("id")}", QueryString.Empty)),

        new("start_site", "Start an emulated site",
            "Starts a whole emulated site: routers on B/IP with networks behind them (virtual, or a simulated MS/TP trunk) and the devices on them, from a site.json and the device profiles it names. Discover it at a router's address. On 127.0.0.1 it needs the read level; any other interface answers that network and needs device control and confirm: ask the person first. Profiles with scripts are refused.",
            ApiLevel.Read, false, false, false, false,
            Schema($$"""{"interface":{"type":"string","description":"127.0.0.1 for this PC only"},"site":{"type":"object","description":"site.json: {name, ipNetwork, routers: [{port, networks: [{network, kind, devices: [names], copies: [{profile, count, firstInstance, name}]}]}]}; port 0 picks a free one"},"profiles":{"type":"object","description":"Each device profile's JSON (.bacdev.json) under the name the site uses"},"confirm":{"type":"boolean","description":"true when the person agreed; needed only on an interface other than loopback"} }""", "interface", "site", "profiles"),
            a => new(HttpMethods.Post, $"{B}/sites", QueryString.Empty,
                Body(new JsonObject { ["interface"] = a.String("interface"), ["site"] = a.Optional("site"), ["profiles"] = a.Optional("profiles"), ["confirm"] = a.Bool("confirm") ?? false }))),

        new("set_site_value", "Set a value inside an emulated site's device",
            "Sets a property inside one device of an emulated site, as its own program would, not over the network.",
            ApiLevel.Read, false, false, true, false,
            Schema($$"""{"id":{"type":"string","description":"Site id from start_site or list_sites, e.g. site-1"},"device":{{Device}},"object":{{Object}},"property":{{Property}},"value":{"description":"The value: number, string, boolean or null"},"type":{"type":"string"},"confirm":{"type":"boolean","description":"true when the person agreed; needed only on an interface other than loopback"} }""", "id", "device", "object", "property", "value"),
            a => new(HttpMethods.Put, $"{B}/sites/{a.Segment("id")}/devices/{a.UInt("device")}/objects/{a.Segment("object")}/properties/{a.Segment("property")}", QueryString.Empty,
                Body(new JsonObject { ["value"] = a.Required("value"), ["type"] = a.OptionalString("type"), ["confirm"] = a.Bool("confirm") ?? false }))),

        new("stop_site", "Stop an emulated site",
            "Stops an emulated site this API started: every router and device in it.",
            ApiLevel.Read, false, false, true, false,
            Schema($$"""{"id":{"type":"string","description":"Site id from start_site or list_sites, e.g. site-1"},"confirm":{"type":"boolean","description":"true when the person agreed; needed only on an interface other than loopback"} }""", "id"),
            a => new(HttpMethods.Delete, $"{B}/sites/{a.Segment("id")}", QueryString.Create("confirm", a.Bool("confirm") == true ? "true" : "false"))),

        new("analyze_capture", "Analyze a capture file",
            "Analyzes a BACnet/IP or MS/TP capture sent as base64, as a job: health findings or hints, statistics, devices or trunk nodes, timing. Nothing is sent to any network and no connection is needed. Follow it with get_job, then get_analyzer. For a large file, a script can POST it to /analyzers and you read it with get_analyzer.",
            ApiLevel.Read, false, false, false, false,
            Schema("""{"kind":{"type":"string","enum":["ip","mstp"],"description":"ip: BACnet/IP; mstp: an MS/TP trunk"},"file":{"type":"string","description":"The pcapng or pcap file (mstp: also a .bactbraw log) as base64"},"name":{"type":"string","description":"A name for the capture, shown in its report"},"baud":{"type":"integer","description":"mstp: the trunk's baud rate, for timing; default 38400, or the raw log's"} }""", "kind", "file"),
            a => new(HttpMethods.Post, $"{B}/analyzers", QueryString.Empty,
                Body(new JsonObject { ["kind"] = a.String("kind"), ["file"] = a.String("file"), ["name"] = a.OptionalString("name"), ["baud"] = a.Int("baud") }))),

        new("list_capture_sources", "Capture interfaces and serial ports",
            "What start_analyzer can listen to on this PC: Npcap capture interfaces (for BACnet/IP) and serial ports (for MS/TP). Opens nothing.",
            ApiLevel.Read, true, false, true, false,
            Schema("{}"),
            a => new(HttpMethods.Get, $"{B}/analyzers/sources", QueryString.Empty)),

        new("start_analyzer", "Listen and analyze live",
            "Listens to BACnet/IP on a capture interface, or to an MS/TP trunk on a serial port (listen-only) or remote agent, and analyzes it as a job. Nothing is transmitted. The source must be named: ask the person which one, never guess a serial port (it may belong to other equipment). get_analyzer works while it listens; cancel_job stops it and keeps the results. 'sim' (mstp) is a simulated trunk. An agent must be known on this PC, with its token in BACTB_AGENT_TOKEN.",
            ApiLevel.Read, false, false, false, true,
            Schema("""{"kind":{"type":"string","enum":["ip","mstp"],"description":"ip: BACnet/IP; mstp: an MS/TP trunk"},"source":{"type":"string","description":"ip: an interface name, its IPv4 address or part of its description; mstp: a serial port, agent://HOST or sim"},"duration":{"type":"string","description":"How long to listen, e.g. 30s, 10m, 2h; default 10m, at most 24h"},"name":{"type":"string","description":"A name shown in the report"},"baud":{"type":"integer","description":"mstp on a serial port: the trunk's baud rate; found by listening when left out"},"filter":{"type":"string","description":"ip: capture filter (BPF); default udp portrange 47808-47823"} }""", "kind", "source"),
            a => new(HttpMethods.Post, $"{B}/analyzers", QueryString.Empty,
                Body(new JsonObject { ["kind"] = a.String("kind"), ["source"] = a.String("source"), ["duration"] = a.OptionalString("duration"), ["name"] = a.OptionalString("name"), ["baud"] = a.Int("baud"), ["filter"] = a.OptionalString("filter") }))),

        new("list_analyzers", "List analyses",
            "The captures and live sources analyzed by this API (the last 8), without their results.",
            ApiLevel.Read, true, false, true, false,
            Schema("{}"),
            a => new(HttpMethods.Get, $"{B}/analyzers", QueryString.Empty)),

        new("get_analyzer", "An analysis",
            "One analysis's results, also while a live one listens. IP: findings (duplicate instances, storms, routing loops, timeouts …), services, broadcasters and per-device statistics. MS/TP: findings, token ring, errors, timing, nodes and events. notes say what was assumed or left out.",
            ApiLevel.Read, true, false, true, false,
            Schema("""{"id":{"type":"string","description":"Analyzer id from analyze_capture, start_analyzer or list_analyzers, e.g. analyzer-1"}}""", "id"),
            a => new(HttpMethods.Get, $"{B}/analyzers/{a.Segment("id")}", QueryString.Empty)),

        new("get_analyzer_transactions", "Requests in a capture",
            "Confirmed requests in an analyzed capture with their outcome, latency and retries, a page at a time.",
            ApiLevel.Read, true, false, true, false,
            Schema("""{"id":{"type":"string","description":"Analyzer id from analyze_capture, start_analyzer or list_analyzers, e.g. analyzer-1"},"problems":{"type":"boolean","description":"Only those that failed, timed out or were retried"},"server":{"type":"string","description":"Only requests to this address: as in the devices list, or an MS/TP MAC"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":10000,"description":"Default 100"} }""", "id"),
            a => new(HttpMethods.Get, $"{B}/analyzers/{a.Segment("id")}/transactions", Query(("problems", a.Bool("problems") == true ? "true" : null), ("server", a.OptionalString("server")),
                ("offset", a.Int("offset")?.ToString(CultureInfo.InvariantCulture)), ("limit", (a.Int("limit") ?? 100).ToString(CultureInfo.InvariantCulture))))),

        new("remove_analyzer", "Remove an analysis",
            "Stops an analysis if it is still running and forgets its results.",
            ApiLevel.Read, false, false, true, false,
            Schema("""{"id":{"type":"string","description":"Analyzer id from analyze_capture, start_analyzer or list_analyzers, e.g. analyzer-1"}}""", "id"),
            a => new(HttpMethods.Delete, $"{B}/analyzers/{a.Segment("id")}", QueryString.Empty)),

        new("take_inventory", "Inventory the site",
            "Reads name, vendor, model, firmware, versions, location and object count of every device heard, as a job (follow it with get_job). Run discover first. With previous_job (or previous, the JSON of an earlier inventory) the result's changes list devices added, missing or no longer answering, and fields that differ.",
            ApiLevel.Read, true, false, true, true,
            Schema("""{"low":{"type":"integer","description":"Lowest device instance"},"high":{"type":"integer","description":"Highest device instance"},"previous_job":{"type":"string","description":"Id of a finished inventory job, e.g. inventory-2"},"previous":{"type":"object","description":"An earlier inventory's JSON"} }"""),
            a => new(HttpMethods.Post, $"{B}/inventory", QueryString.Empty,
                Body(new JsonObject { ["low"] = a.Int("low"), ["high"] = a.Int("high"), ["previousJob"] = a.OptionalString("previous_job"), ["previous"] = a.Optional("previous") }))),

        new("export_ede", "Export an EDE point list",
            "A device's point list as an EDE 2.3 file (semicolon CSV): names, types, descriptions, limits, units, settable and COV. Reads every object, so it can take a while.",
            ApiLevel.Read, true, false, true, true,
            Schema($$"""{"device":{{Device}},"project":{"type":"string","description":"PROJECT_NAME in the header; default the device name"} }""", "device"),
            a => new(HttpMethods.Get, $"{B}/devices/{a.UInt("device")}/ede", Query(("project", a.OptionalString("project"))))),

        new("run_soak_test", "Run a soak test",
            "Reads a device over and over for a time, as a job: success rate, latency percentiles, errors and a per-minute table. Follow it with get_job; cancel_job ends it early and keeps the numbers. cov also holds subscriptions during the run and needs the write level.",
            ApiLevel.Read, false, false, true, true,
            Schema($$"""{"device":{{Device}},"duration":{"type":"string","description":"e.g. 30s, 10m (default) or 8h; at most 24h"},"interval":{"type":"string","description":"Pause between rounds, default 1s"},"points":{"type":"array","items":{"type":"string"},"description":"e.g. av:1 or av:1 status-flags; default up to 10 present values"},"cov":{"type":"array","items":{"type":"string"},"description":"Objects to subscribe to"},"min_success":{"type":"number","description":"Success rate needed to pass, 0 to 1, default 0.99"} }""", "device"),
            a => new(HttpMethods.Post, $"{B}/devices/{a.UInt("device")}/soak", QueryString.Empty,
                Body(new JsonObject { ["duration"] = a.OptionalString("duration"), ["interval"] = a.OptionalString("interval"), ["points"] = a.Optional("points"), ["cov"] = a.Optional("cov"), ["minSuccess"] = a.Optional("min_success") }))),

        new("acknowledge_alarm", "Acknowledge an alarm",
            "Acknowledges an object's event transition (AcknowledgeAlarm) with the time stamp the device reports: the first unacknowledged one, or the one named. The device records who acknowledged it and tells its other recipients, so ask the person first.",
            ApiLevel.Write, false, false, false, true,
            Schema($$"""{"device":{{Device}},"object":{{Object}},"transition":{"type":"string","enum":["to-offnormal","to-fault","to-normal"],"description":"Default: the first unacknowledged"},"source":{"type":"string","description":"Who acknowledges, e.g. the person's name; default the client's name"} }""", "device", "object"),
            a => new(HttpMethods.Post, $"{B}/devices/{a.UInt("device")}/objects/{a.Segment("object")}/acknowledge", QueryString.Empty,
                Body(new JsonObject { ["transition"] = a.OptionalString("transition"), ["source"] = a.OptionalString("source") }))),

        new("list_recipients", "Recipient_List of a Notification Class",
            "Who a Notification Class sends event notifications to: each recipient, process id, confirmed or not, transitions, days and hours, and whether it is this PC.",
            ApiLevel.Read, true, false, true, true,
            Schema($$"""{"device":{{Device}},"notification_class":{"type":"string","description":"e.g. nc:1 or 1"} }""", "device", "notification_class"),
            a => new(HttpMethods.Get, $"{B}/devices/{a.UInt("device")}/notification-classes/{a.Segment("notification_class")}/recipients", QueryString.Empty)),

        new("add_recipient", "Send this PC a class's notifications",
            "Adds this PC to a Notification Class's Recipient_List (every day, all transitions), so its event notifications arrive as 'event' events. The entry is removed when the API stops or disconnects, or with remove_recipient. Changes the device: ask the person first.",
            ApiLevel.Write, false, false, true, true,
            Schema($$"""{"device":{{Device}},"notification_class":{"type":"string","description":"e.g. nc:1 or 1"},"confirmed":{"type":"boolean","description":"Confirmed notifications, default false"},"process":{"type":"integer","minimum":0,"description":"Process id, default this API's"} }""", "device", "notification_class"),
            a => new(HttpMethods.Post, $"{B}/devices/{a.UInt("device")}/notification-classes/{a.Segment("notification_class")}/recipients", QueryString.Empty,
                Body(new JsonObject { ["confirmed"] = a.Bool("confirmed"), ["process"] = a.Int("process") }))),

        new("remove_recipient", "Stop sending this PC a class's notifications",
            "Removes this PC's entries from a Notification Class's Recipient_List: the given process id, or every entry for this PC. Changes the device: ask the person first.",
            ApiLevel.Write, false, false, true, true,
            Schema($$"""{"device":{{Device}},"notification_class":{"type":"string","description":"e.g. nc:1 or 1"},"process":{"type":"integer","minimum":0,"description":"Only this process id; omit for every entry for this PC"} }""", "device", "notification_class"),
            a => new(HttpMethods.Delete, $"{B}/devices/{a.UInt("device")}/notification-classes/{a.Segment("notification_class")}/recipients",
                a.Int("process") is { } p ? QueryString.Create("process", p.ToString(CultureInfo.InvariantCulture)) : QueryString.Empty)),

        new("time_sync", "Set a device's clock",
            "Sends TimeSynchronization (or UTCTimeSynchronization) to one device. time is ISO 8601 (default now); without an offset it is sent as written. Schedules, calendars and trend logs follow the clock: ask the person first.",
            ApiLevel.Write, false, false, true, true,
            Schema($$"""{"device":{{Device}},"time":{"type":"string","description":"e.g. 2030-01-02T03:04:05, default now"},"utc":{"type":"boolean","description":"Send UTCTimeSynchronization"} }""", "device"),
            a => new(HttpMethods.Post, $"{B}/devices/{a.UInt("device")}/time-sync", QueryString.Empty, Body(new JsonObject { ["time"] = a.OptionalString("time"), ["utc"] = a.Bool("utc") }))),

        new("create_object", "Create an object",
            "Creates an object in a device (CreateObject): by type (the device picks the instance) or with an instance, with a name and initial values such as {\"units\": \"degrees-celsius\", \"present-value\": 21.5}. Returns the new object. Ask the person first.",
            ApiLevel.Write, false, false, false, true,
            Schema($$"""{"device":{{Device}},"type":{"type":"string","description":"Object type, e.g. analog-value, binary-value, multi-state-value"},"instance":{"type":"integer","minimum":0,"maximum":4194302,"description":"Instance; omit to let the device choose"},"name":{"type":"string","description":"Object name"},"values":{"type":"object","description":"Initial values by property name: number, text, true/false","additionalProperties":true} }""", "device", "type"),
            a => new(HttpMethods.Post, $"{B}/devices/{a.UInt("device")}/objects", QueryString.Empty, Body(new JsonObject { ["type"] = a.String("type"), ["instance"] = a.Int("instance"), ["name"] = a.OptionalString("name"), ["values"] = a.Optional("values") }))),

        new("send_text_message", "Send a text message",
            "Sends a text message to one device (ConfirmedTextMessage, or unconfirmed with confirmed: false). It may show on an operator's screen: ask the person first.",
            ApiLevel.Write, false, false, false, true,
            Schema($$"""{"device":{{Device}},"message":{"type":"string"},"urgent":{"type":"boolean"},"class":{"type":["integer","string"],"description":"Message class: a number or text"},"confirmed":{"type":"boolean","description":"Default true"} }""", "device", "message"),
            a => new(HttpMethods.Post, $"{B}/devices/{a.UInt("device")}/text-message", QueryString.Empty, Body(new JsonObject { ["message"] = a.String("message"), ["urgent"] = a.Bool("urgent"), ["class"] = a.Optional("class"), ["confirmed"] = a.Bool("confirmed") }))),

        new("delete_object", "Delete an object",
            "Deletes an object from a device (DeleteObject). It cannot be undone from here. Device control: ask the person first, then send confirm: true.",
            ApiLevel.DeviceControl, false, true, true, true,
            Schema($$"""{"device":{{Device}},"object":{{Object}},"confirm":{"type":"boolean","const":true,"description":"Must be true: the person agreed"} }""", "device", "object", "confirm"),
            a => new(HttpMethods.Delete, $"{B}/devices/{a.UInt("device")}/objects/{a.Segment("object")}", QueryString.Create("confirm", a.Bool("confirm") == true ? "true" : "false"))),

        new("time_sync_all", "Set every device's clock",
            "Broadcasts TimeSynchronization (or UTC) to every device, or every device on one network. Device control: ask the person first, then send confirm: true.",
            ApiLevel.DeviceControl, false, true, true, true,
            Schema("""{"time":{"type":"string","description":"e.g. 2030-01-02T03:04:05, default now"},"utc":{"type":"boolean"},"network":{"type":"integer","minimum":1,"maximum":65534,"description":"Only this network; omit for a global broadcast"},"confirm":{"type":"boolean","const":true,"description":"Must be true: the person agreed"} }""", "confirm"),
            a => new(HttpMethods.Post, $"{B}/time-sync", QueryString.Empty, Body(new JsonObject { ["time"] = a.OptionalString("time"), ["utc"] = a.Bool("utc"), ["network"] = a.Int("network"), ["confirm"] = a.Bool("confirm") ?? false }))),

        new("send_text_message_all", "Text message to every device",
            "Broadcasts an UnconfirmedTextMessage to every device, or every device on one network. Device control: ask the person first, then send confirm: true.",
            ApiLevel.DeviceControl, false, false, false, true,
            Schema("""{"message":{"type":"string"},"urgent":{"type":"boolean"},"class":{"type":["integer","string"],"description":"Message class: a number or text"},"network":{"type":"integer","minimum":1,"maximum":65534,"description":"Only this network; omit for a global broadcast"},"confirm":{"type":"boolean","const":true,"description":"Must be true: the person agreed"} }""", "message", "confirm"),
            a => new(HttpMethods.Post, $"{B}/text-message", QueryString.Empty, Body(new JsonObject { ["message"] = a.String("message"), ["urgent"] = a.Bool("urgent"), ["class"] = a.Optional("class"), ["network"] = a.Int("network"), ["confirm"] = a.Bool("confirm") ?? false }))),

        new("you_are", "Give a new device its instance (You-Are)",
            "Sends You-Are to a device heard by listen_who_am_i (by its serial number), giving it a device instance; then waits for its I-Am. Refused if the instance already answers. Device control: ask the person first, then send confirm: true.",
            ApiLevel.DeviceControl, false, true, false, true,
            Schema("""{"serial":{"type":"string","description":"Serial number from listen_who_am_i"},"instance":{"type":"integer","minimum":0,"maximum":4194302},"confirm":{"type":"boolean","const":true,"description":"Must be true: the person agreed"} }""", "serial", "instance", "confirm"),
            a => new(HttpMethods.Post, $"{B}/you-are", QueryString.Empty, Body(new JsonObject { ["serial"] = a.String("serial"), ["instance"] = a.UInt("instance"), ["confirm"] = a.Bool("confirm") ?? false }))),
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

    /// <summary>A query string of the given pairs, leaving out unset (null) values.</summary>
    private static QueryString Query(params (string Name, string? Value)[] pairs) =>
        pairs.Where(p => p.Value is not null).Aggregate(QueryString.Empty, (q, p) => q.Add(p.Name, p.Value!));

    private static QueryString RelinquishQuery(McpArgs a)
    {
        var query = QueryString.Create("priority", a.UInt("priority").ToString(CultureInfo.InvariantCulture));
        return a.Int("index") is { } i ? query.Add("index", i.ToString(CultureInfo.InvariantCulture)) : query;
    }

    private static QueryString RangeQuery(McpArgs a)
    {
        var query = QueryString.Empty;
        foreach (var name in new[] { "position", "sequence", "count", "index" })
        {
            if (a.Int(name) is { } v)
            {
                query = query.Add(name, v.ToString(CultureInfo.InvariantCulture));
            }
        }

        return a.OptionalString("time") is { } t ? query.Add("time", t) : query;
    }

    private static QueryString IndexQuery(McpArgs a) => a.Int("index") is { } i ? QueryString.Create("index", i.ToString(CultureInfo.InvariantCulture)) : QueryString.Empty;
}

/// <summary>A tool's arguments, checked on the way in (wrong ones become the tool's error, for the assistant to fix).</summary>
internal sealed class McpArgs(JsonObject args)
{
    public JsonNode? Optional(string name) => args[name]?.DeepClone();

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
