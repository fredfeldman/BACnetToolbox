namespace BACnetToolbox.Engine.Tools;

/// <summary>One item of a checklist: what to check, why, and how to check it on site.</summary>
public sealed record GuideCheck(string Title, string Detail, string HowToCheck, string Reference);

/// <summary>A symptom, what usually causes it, and which feature of the tool confirms it.</summary>
public sealed record GuideSymptom(string Area, string Symptom, IReadOnlyList<string> Causes, IReadOnlyList<string> Confirm);

/// <summary>
/// Built-in field troubleshooting guides [PLAN §3.12]: the MS/TP wiring checklist from TIA-485 and
/// [135 §9.2], and symptom → likely cause → the feature that confirms it. Plain data, shown by the app's
/// Tools tab and by <c>bactb guide</c>.
/// </summary>
public static class FieldGuides
{
    public static IReadOnlyList<GuideCheck> MstpWiring { get; } =
    [
        new("Termination at both ends only",
            "One terminator matched to the cable (about 120 Ω) at each physical end of the trunk, and none in between. A missing terminator causes reflections; extra ones load the line until the signal is too small.",
            "Power the trunk down and measure between + and − at any point. About 60 Ω means two terminators; about 120 Ω means one is missing; about 40 Ω means three. Unpower or unplug bias first, or it skews the reading.",
            "TIA-485, 135 §9.2"),
        new("One bias point per segment",
            "Bias resistors hold the idle line in a known state (+ above − by at least 200 mV), so receivers do not read noise as start bits. Exactly one set per segment, usually at the router or one end; several sets overload the drivers.",
            "With the trunk powered and quiet, measure + to − at the far end: it should read well above 0.2 V. Near 0 V means no bias; check which devices have bias jumpers on.",
            "135 §9.2.2"),
        new("A/B polarity the same on every device",
            "Vendors label the pair +/−, A/B or D+/D−, and some swap what A and B mean. A reversed device decodes nothing, or answers in garbage that becomes CRC errors on its turn.",
            "Look at the analyzer's Bus view: errors that cluster on one node's turn, or a node that is polled but never answers, often means swapped wires at that node.",
            "TIA-485"),
        new("Shield continuous, grounded at one end",
            "Join the shield through every device, insulated from the device's earth, and ground it at one point only (usually the router end). Grounding it at many points makes ground loops.",
            "Lift the shield's ground and measure resistance from shield to earth at the other end: it should be open. Check that each device carries the shield through instead of cutting it.",
            "135 §9.2.1"),
        new("A common reference wire",
            "RS-485 receivers tolerate −7 V to +12 V of common-mode voltage. Devices on different supplies need a third conductor tying their signal commons together, or the difference drifts out of range and frames break when loads switch.",
            "Measure DC volts from each device's signal common to the router's: more than a few volts means the reference is missing or broken.",
            "TIA-485"),
        new("Daisy chain, no stars or long stubs",
            "The trunk goes device to device. Stars and tees make reflections that termination at the ends cannot remove. Keep any drop to a device as short as possible.",
            "Walk the trunk or read the as-built drawing. Errors that rise with baud rate on an otherwise good trunk point to topology.",
            "TIA-485, 135 §9.2"),
        new("Cable and length",
            "Shielded twisted pair with an impedance of 100–130 Ω and low capacitance (under about 100 pF/m between conductors). Up to 1200 m per segment with AWG 18; use repeaters or routers beyond that, and less length at 115200 baud or with poorer cable.",
            "Check the cable's datasheet. Use the timing calculator: long cable and high baud rates leave little margin.",
            "135 §9.2.1"),
        new("Unit loads",
            "A segment carries at most 32 unit loads. Devices with ¼- or ⅛-unit-load transceivers allow more (up to 128 or 256), but MS/TP masters use addresses 0–127 only.",
            "Add up the unit loads from each device's datasheet. Over the limit, split the trunk or add a repeater.",
            "TIA-485, 135 §9.2"),
        new("One baud rate per segment",
            "Every device on a segment runs at the same baud rate. Auto-bauding devices need traffic to lock on, so they can fail to join a quiet trunk.",
            "In the analyzer, many octets outside any frame (noise %) or a node that never answers a poll often means a wrong baud rate. Try the analyzer at the other rates.",
            "135 §9.2"),
        new("Unique MAC addresses and a sensible Max_Master",
            "Each MAC address appears once per segment, masters 0–127 and slaves 128–254. Max_Master on every master must cover the highest master. Packing addresses low and setting Max_Master just above them shortens polling and lets new devices join sooner.",
            "The analyzer's hints name probable duplicate MACs and the Max_Master that would cover the masters seen. The timing calculator shows how long a new station takes to be found.",
            "135 §9.5"),
        new("Separate from power wiring",
            "Run the trunk away from mains and VFD output cables, and cross them at right angles. VFDs are the usual source of bursts of errors that come and go with load.",
            "Errors that rise when plant starts (pumps, fans on VFDs) point to noise pickup; check the routing and the shield.",
            "Practice"),
    ];

    public static IReadOnlyList<GuideSymptom> Symptoms { get; } =
    [
        new("MS/TP", "Devices drop out and come back at random",
            ["Two devices share a MAC address", "Marginal wiring: missing termination or bias, reflections", "A device that resets (power, watchdog)", "A token loop so long that clients give up"],
            ["MS/TP analyzer → Events: ring changes, and which node leaves and rejoins", "Hints: probable duplicate MAC, errors clustered on one node's turn", "Frames filtered to that MAC around the time it drops"]),
        new("MS/TP", "Many CRC errors",
            ["Termination, bias, shield or polarity", "A baud rate mismatch", "Noise from VFDs or mains wiring", "Cable too long for the baud rate"],
            ["MS/TP analyzer → Bus: errors per node and the noise %", "Hints: errors clustered on one node (that node's wiring) or spread (the segment)", "Calculators → Check frame: whether a pasted frame's CRCs are right"]),
        new("MS/TP", "One device never appears",
            ["Wrong baud rate or swapped polarity at that device", "Its MAC is above Max_Master, so nobody polls it", "Its MAC is a duplicate of another device", "It is a slave (MAC 128–254): it never takes the token, so only Who-Is to it finds it"],
            ["MS/TP analyzer: Poll-For-Master frames to its address, and whether anything answers", "Hints: Max_Master lower than the masters seen", "Timing calculator: how long a new station waits to be polled"]),
        new("MS/TP", "Reads through the router are slow or time out",
            ["A long token loop (many devices, low baud rate, large frames)", "The router's Max_Info_Frames is 1, so it sends one request per token", "A device that answers late or postpones (Reply-Postponed)", "Too many clients polling the trunk"],
            ["MS/TP analyzer → Bus: measured token loop, reply delays per node, utilisation", "Timing calculator: compare the expected loop with the measured one", "Soak test: latency percentiles over time"]),
        new("MS/TP", "The whole trunk stops now and then",
            ["The token is lost: a device reset or crashed while holding it", "A device that keeps transmitting (stuck driver)", "A ground loop or a surge on the trunk"],
            ["MS/TP analyzer → Events: token lost, claims, and what came just before", "Frames around the event: a node that sent last, or a stream of noise"]),
        new("BACnet/IP", "Devices on another subnet are not found",
            ["BBMD tables do not list each other (one-sided BDT entries)", "Wrong broadcast mask in a BDT entry", "A foreign device not registered, or its registration expired", "Routers or firewalls drop UDP 47808"],
            ["BBMD audit: reads every BDT and FDT and lists one-sided entries (bdt-one-sided) and masks (bdt-mask)", "IP analyzer: Forwarded-NPDUs and their sources", "Discover with and without registering at a BBMD as a foreign device"]),
        new("BACnet/IP", "Broadcast storms, or each I-Am arrives twice",
            ["Two BBMDs on one subnet", "A BBMD loop through two paths", "Two routers to the same network (a network loop)"],
            ["IP analyzer health checks: broadcasts that arrive twice (duplicate-broadcast), two routers claiming one network (router-conflict)", "BBMD audit: BBMDs that look like one subnet (bbmd-same-subnet)"]),
        new("Both", "Two devices with the same device instance",
            ["A copied controller configuration", "A replacement installed while the old one is still on line"],
            ["IP analyzer health checks: duplicate-instance, with both addresses", "Discover: the same instance answering from two addresses"]),
        new("Both", "A device answers Who-Is but reads fail or abort",
            ["Max_APDU or segmentation mismatch: the reply does not fit", "A router in between with a smaller Max_NPDU", "Reads of large properties (Object_List) without segmentation"],
            ["Compliance check: segmentation and Max_APDU against the I-Am", "Decoder: open the Abort or Reject and read its reason", "Explorer: Object_List falls back to indexed reads"]),
        new("Both", "COV notifications stop after a while",
            ["The subscription's lifetime ran out and was not renewed", "The device's subscription table is full", "The device restarted and lost its subscriptions"],
            ["COV monitor: lifetime, renewals and state for each subscription", "Soak test with COV: notifications per minute over hours"]),
        new("BACnet/SC", "A node cannot connect to the hub",
            ["Its certificate has expired, is not yet valid, or the clock is wrong", "It was signed by a different CA than the hub trusts", "TLS inspection on the PC or firewall re-signs the connection", "Two nodes with the same VMAC or UUID"],
            ["BACnet/SC tab → Certificate check", "Connection steps and failed attempts: DNS, TCP, TLS, WebSocket, with the error code", "bactb sc connect: the same steps from the command line"]),
    ];
}
