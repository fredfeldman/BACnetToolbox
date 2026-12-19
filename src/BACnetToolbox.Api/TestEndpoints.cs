using System.Text;
using System.Text.Json.Nodes;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Compliance;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Testing;
using BACnetToolbox.Project.Export;
using BACnetToolbox.Project.Reports;
using BACnetToolbox.Protocol;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;

namespace BACnetToolbox.Api;

/// <summary>
/// The compliance check and test sequences as jobs (M16, PLAN §3.19), and their JUnit, HTML and PDF reports. The plain
/// compliance check needs the write level: it changes nothing, but it probes the write services with an object that
/// does not exist, and the read level promises that no write is ever sent. Write tests, the DCC test and sequences
/// with write steps are device control.
/// </summary>
internal static class TestEndpoints
{
    private const int MaxSequenceText = 1_000_000;
    private const int MaxDepth = 50;

    public static void Map(WebApplication app, ApiServer server)
    {
        var api = app.MapGroup(ApiServer.BasePath);
        var session = server.Session;

        api.MapPost("/devices/{instance}/compliance", async (uint instance, ComplianceRequest? body, HttpContext ctx) =>
        {
            body ??= new ComplianceRequest();
            var level = body.WriteTests || body.DccTest ? ApiLevel.DeviceControl : ApiLevel.Write;
            var (device, options, client) = server.Prepare(ctx, level, $"run a compliance check on device {instance}", () =>
                (ApiEndpoints.Device(session, instance), Options(body, instance), session.ConnectedClient));
            var action = $"run a compliance check on device {instance}"
                + (body.WriteTests ? $", with write tests (command {(options.TestObject is { } t ? t.ToString() : "the first free value object, never an output,")} and relinquish it)" : "")
                + (body.DccTest ? $", with the DCC test (the device goes silent for a moment){(body.Password is { Length: > 0 } ? " and a password" : "")}" : "");
            var job = await server.ChangeJobAsync(ctx, level, "compliance", action, body.Confirm, async (job, ct) =>
            {
                job.Report(0, null, "starting");
                var checker = new ComplianceChecker(client, options);
                Follow(job, h => checker.Progress += h);
                var report = await server.Gate.RunAsync(instance, server.SlowLink, () => checker.RunAsync(device, ct), ct);
                return TestReport.From($"BACnet compliance: device {instance}", report);
            });
            return Results.Accepted($"{ApiServer.BasePath}/jobs/{job.Id}", job);
        });

        api.MapPost("/devices/{instance}/test-sequence", async (uint instance, SequenceRequest? body, HttpContext ctx) =>
        {
            body ??= new SequenceRequest(null, null, null);
            var sequence = Sequence(body);
            var steps = Steps(sequence).ToList();
            var writes = steps.Where(s => s.ContainsKey("write")).ToList();
            var level = writes.Count > 0 ? ApiLevel.DeviceControl : steps.Any(s => s.ContainsKey("waitCov")) ? ApiLevel.Write : ApiLevel.Read;
            var name = sequence["name"] is { } n ? $" \"{n}\"" : "";
            var (device, client) = server.Prepare(ctx, level, $"run test sequence{name} on device {instance}", () => (ApiEndpoints.Device(session, instance), session.ConnectedClient));
            var action = $"run test sequence{name} on device {instance}{Writes(writes, sequence)}";
            var job = await server.ChangeJobAsync(ctx, level, "test", action, body.Confirm, async (job, ct) =>
            {
                job.Report(0, null, "starting");
                var runner = new SequenceRunner(client, device.Address, device.IAm.Device);
                Follow(job, h => runner.Progress += h);
                var report = await server.Gate.RunAsync(instance, server.SlowLink, () => runner.RunAsync(sequence, ct), ct);
                return TestReport.From($"BACnet test sequence: device {instance}", report);
            });
            return Results.Accepted($"{ApiServer.BasePath}/jobs/{job.Id}", job);
        });

        api.MapGet("/jobs/{id}/report", (string id, string? format) =>
        {
            var job = server.Jobs.Get(id) ?? throw new KeyNotFoundException($"No job '{id}' (only the last {JobManager.Kept} are kept).");
            if (job.Result is not TestReport test)
            {
                throw job.State == "running"
                    ? new ApiException(StatusCodes.Status409Conflict, $"{id} is still running.")
                    : new ArgumentException($"{id} has no test report ({job.Kind}, {job.State}).");
            }

            using var output = new MemoryStream();
            switch (format?.Trim().ToLowerInvariant())
            {
                case null or "" or "junit":
                    ReportWriter.WriteJUnit(output, test.Title, [test.Source]);
                    return Results.Bytes(output.ToArray(), "application/xml");
                case "html":
                    using (var w = new StreamWriter(output, new UTF8Encoding(false), leaveOpen: true))
                    {
                        ReportWriter.WriteHtml(w, test.Title, [test.Source]);
                    }

                    return Results.Bytes(output.ToArray(), "text/html; charset=utf-8");
                case "pdf":
                    ReportPdf.Write(HealthReports.Compliance(test.Title, [test.Source]), output);
                    return Results.Bytes(output.ToArray(), "application/pdf", $"{id}.pdf");
                default:
                    throw new ArgumentException("format is junit (default), html or pdf.");
            }
        });
    }

    private static void Follow(JobManager.Job job, Action<Action<CheckResult>> subscribe)
    {
        var done = 0;
        subscribe(r => job.Report(++done, null, $"{TestReport.Name(r.Status)}: {r.Id} {r.Title}"));
    }

    private static ComplianceOptions Options(ComplianceRequest body, uint instance)
    {
        if (body.MaxObjects is < 1 or > 10_000)
        {
            throw new ArgumentException("maxObjects is 1 to 10000.");
        }

        if (body.Wait is { } w && !(w is > 0 and <= 60))
        {
            throw new ArgumentException("wait is more than 0 and at most 60 seconds.");
        }

        var claims = new List<DeviceClaims>();
        if (!string.IsNullOrWhiteSpace(body.Pics))
        {
            claims.Add(EpicsReader.Parse(body.Pics));
        }

        if (!string.IsNullOrWhiteSpace(body.Ede))
        {
            var rows = EdeFile.Read(new StringReader(body.Ede));
            var mine = EdeFile.ToClaims(rows, instance);
            if (mine.Objects.Count == 0)
            {
                throw new FormatException($"ede has no rows for device {instance} ({rows.Count} rows in all).");
            }

            claims.Add(mine);
        }

        return new ComplianceOptions
        {
            WriteTests = body.WriteTests,
            DccTest = body.DccTest,
            Password = body.Password,
            TestObject = string.IsNullOrWhiteSpace(body.TestObject) ? null : BacnetParse.ParseObject(body.TestObject),
            MaxObjects = body.MaxObjects ?? 500,
            Wait = TimeSpan.FromSeconds(body.Wait ?? 4),
            Claims = claims,
        };
    }

    /// <summary>The sequence from the request, with its variables overridden, checked as far as it can be without the device.</summary>
    private static JsonObject Sequence(SequenceRequest body)
    {
        if (body.Sequence is null == string.IsNullOrWhiteSpace(body.Yaml))
        {
            throw new ArgumentException("Give sequence (an object with steps) or yaml (the text of a YAML sequence), not both.");
        }

        var sequence = body.Sequence ?? Yaml(body.Yaml!);
        if (sequence["variables"] is not (null or JsonObject))
        {
            throw new FormatException("'variables' is an object of name and value.");
        }

        foreach (var (name, value) in body.Variables ?? [])
        {
            if (sequence["variables"] is not JsonObject variables)
            {
                sequence["variables"] = variables = [];
            }

            variables[name] = value?.DeepClone();
        }

        if (sequence["steps"] is not JsonArray { Count: > 0 })
        {
            throw new FormatException("The sequence has no 'steps'.");
        }

        return sequence;
    }

    /// <summary>YAML without aliases (a few lines of them can expand to gigabytes) or very deep nesting.</summary>
    private static JsonObject Yaml(string text)
    {
        if (text.Length > MaxSequenceText)
        {
            throw new FormatException("The sequence is too long.");
        }

        try
        {
            var parser = new Parser(new StringReader(text));
            var depth = 0;
            while (parser.MoveNext())
            {
                depth += parser.Current!.NestingIncrease;
                if (parser.Current is AnchorAlias)
                {
                    throw new FormatException("YAML aliases (*name) are not accepted here.");
                }

                if (depth > MaxDepth)
                {
                    throw new FormatException("The sequence is nested too deeply.");
                }
            }

            return SequenceRunner.Parse(text, yaml: true);
        }
        catch (YamlException ex)
        {
            throw new FormatException($"yaml line {ex.Start.Line}: {ex.Message}");
        }
    }

    /// <summary>Every step, including those inside a repeat.</summary>
    private static IEnumerable<JsonObject> Steps(JsonObject parent) =>
        (parent["steps"] as JsonArray ?? []).OfType<JsonObject>().SelectMany(s => Steps(s).Prepend(s));

    /// <summary>What the sequence writes, for the person asked to allow it and the audit file.</summary>
    private static string Writes(List<JsonObject> writes, JsonObject sequence)
    {
        if (writes.Count == 0)
        {
            return "";
        }

        const int Shown = 20;
        var list = writes.Take(Shown).Select(s => $"{s["write"]} = {s["value"]?.ToString() ?? "?"}{(s["priority"] is { } p ? $" at priority {p}" : "")}");
        var variables = sequence["variables"] is JsonObject { Count: > 0 } v && writes.Any(s => s.ToJsonString().Contains("${", StringComparison.Ordinal))
            ? $" (with {string.Join(", ", v.Select(kv => $"{kv.Key} = {kv.Value}"))})" : "";
        return $", which writes {string.Join("; ", list)}{(writes.Count > Shown ? $"; and {writes.Count - Shown} more" : "")}{variables}";
    }
}
