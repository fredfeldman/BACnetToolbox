using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Emulation;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;
using Host = BACnetToolbox.Integration.Tests.EmulationTests.Host;

namespace BACnetToolbox.Integration.Tests;

/// <summary>COV limits learned by the cloner (<c>--probe-cov</c>) and kept by the emulation.</summary>
public sealed class CovLimitTests
{
    private const int Unlimited = ProfileCov.UnlimitedSubscriptions;

    private static readonly ObjectIdentifier Ai1 = new(ObjectType.AnalogInput, 1);
    private static readonly ObjectIdentifier Av1 = new(ObjectType.AnalogValue, 1);

    /// <summary>A device with unusual limits: COV on analog inputs only, 5 subscriptions, no indefinite ones, at most 8 h, no confirmed notifications.</summary>
    private static Task<Host> FussyDeviceAsync() => Host.StartAsync(n =>
    {
        var profile = SimProfile.FromCounts("ai:2,av:2,bv:1", new SimDeviceOptions { Instance = 4301, AnnounceOnStart = false, Seed = 1 });
        return new SimulatedDevice(n, profile.Device with { MaxCovSubscriptions = 5 }, profile.Build().Objects)
        {
            Behaviour = new EmulationBehaviour
            {
                CovObjectTypes = new HashSet<ObjectType> { ObjectType.AnalogInput },
                CovNotSupported = new BacnetError(ErrorClass.Services, ErrorCode.ServiceRequestDenied),
                CovFull = new BacnetError(ErrorClass.Resources, ErrorCode.NoSpaceForObject),
                CovIndefinite = RecordedReply.Parse("error:services:value-out-of-range"),
                CovConfirmed = RecordedReply.Parse("reject:parameter-out-of-range"),
                MaxCovLifetime = 28800,
                CovLifetimeTooLong = RecordedReply.Parse("error:services:invalid-parameter-data-type"),
            },
        };
    });

    private static Task<ConfirmedResponse> SubscribeAsync(Host h, ObjectIdentifier o, uint process, bool confirmed = false, uint? lifetime = 60) =>
        h.Client.SendConfirmedAsync(h.Address, ConfirmedService.SubscribeCov, ServiceCodec.Encode(new SubscribeCovRequest(process, o, confirmed, lifetime)));

    [Fact]
    public async Task Clone_learns_the_cov_limits_and_the_emulation_keeps_them()
    {
        await using var original = await FussyDeviceAsync();
        var profile = await original.CloneAsync(new CloneOptions { LatencySamples = 0, ProbeCov = true });

        var cov = profile.Behaviour!.Cov!;
        Assert.Equal(["analog-input"], cov.ObjectTypes);
        Assert.Equal("services:service-request-denied", cov.NotSupported);
        Assert.Equal(5, cov.MaxSubscriptions);
        Assert.Equal("resources:no-space-for-object", cov.Full);
        Assert.Equal("error:services:value-out-of-range", cov.Indefinite);
        Assert.Equal("reject:parameter-out-of-range", cov.Confirmed);
        Assert.Equal(28800u, cov.MaxLifetime);
        Assert.Equal("error:services:invalid-parameter-data-type", cov.LifetimeTooLong);

        // The probe cleaned up after itself.
        Assert.Equal(0, original.Device.CovSubscriptionCount);

        // Round trip through JSON, then emulate: the same answers.
        profile = DeviceProfile.Parse(profile.ToJson());
        profile.Behaviour!.LatencyMs = null;
        await using var emu = await Host.EmulateAsync(profile.Renumber(4302, "Emulated"));
        var again = await emu.CloneAsync(new CloneOptions { LatencySamples = 0, ProbeCov = true });
        Assert.DoesNotContain(ProfileDiff.Compare(profile, again, new DiffOptions { IgnoreInstance = true, IgnorePresentValue = true, CompareLatency = false }), d => d.Kind == DiffKind.Behaviour);

        var ex = await Assert.ThrowsAsync<BacnetServiceException>(() => SubscribeAsync(emu, Av1, 1));
        Assert.Equal(new BacnetError(ErrorClass.Services, ErrorCode.ServiceRequestDenied), ex.BasicError);
        ex = await Assert.ThrowsAsync<BacnetServiceException>(() => SubscribeAsync(emu, Ai1, 1, lifetime: 86400));
        Assert.Equal(new BacnetError(ErrorClass.Services, ErrorCode.InvalidParameterDataType), ex.BasicError);
        ex = await Assert.ThrowsAsync<BacnetServiceException>(() => SubscribeAsync(emu, Ai1, 1, confirmed: true));
        Assert.Equal(RejectReason.ParameterOutOfRange, ex.RejectReason);
        for (uint i = 0; i < 5; i++)
        {
            await SubscribeAsync(emu, Ai1, 10 + i);
        }

        ex = await Assert.ThrowsAsync<BacnetServiceException>(() => SubscribeAsync(emu, Ai1, 99));
        Assert.Equal(new BacnetError(ErrorClass.Resources, ErrorCode.NoSpaceForObject), ex.BasicError);
    }

    [Fact]
    public async Task Without_the_probe_nothing_is_subscribed_and_defaults_apply()
    {
        await using var original = await FussyDeviceAsync();
        var profile = await original.CloneAsync(new CloneOptions { LatencySamples = 0 });
        Assert.Null(profile.Behaviour!.Cov);
        Assert.Equal(0, original.Device.CovNotificationsSent);

        var b = DeviceProfile.Parse("""{ "device": { "instance": 1 } }""").BuildBehaviour();
        Assert.Null(b.CovObjectTypes);
        Assert.Null(b.CovIndefinite);
        Assert.Null(b.MaxCovLifetime);
    }

    [Fact]
    public async Task A_generous_device_reports_its_limit_as_higher_than_tried()
    {
        await using var original = await EmulationTests.Host.SimulatorAsync("ai:1,av:1");
        var profile = await original.CloneAsync(new CloneOptions { LatencySamples = 0, ProbeCov = true, MaxCovProbe = 10 });
        var cov = profile.Behaviour!.Cov!;
        Assert.Equal(["analog-input", "analog-value"], cov.ObjectTypes);
        Assert.Null(cov.Indefinite);
        Assert.Null(cov.Confirmed);
        Assert.Null(cov.MaxLifetime);
        Assert.Equal(10, cov.MaxSubscriptions);
        Assert.Null(cov.Full);
        Assert.Equal(CovLimitTests.Unlimited, cov.Limit);
        Assert.Contains(profile.Source!.Notes!, n => n.Contains("limit is higher", StringComparison.Ordinal));
        Assert.Equal(0, original.Device.CovSubscriptionCount);
    }
}
