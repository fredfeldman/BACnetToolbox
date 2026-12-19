using System.Collections.Concurrent;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Compliance;

/// <summary>Commanding, COV and DCC: the checks that change something, each behind its consent flag.</summary>
public sealed partial class ComplianceChecker
{
    private static readonly ObjectType[] ValueTypes = [ObjectType.AnalogValue, ObjectType.BinaryValue, ObjectType.MultiStateValue];

    /// <summary>The named test object, or the first commandable value object (never an output, which moves equipment).</summary>
    /// <summary>
    /// The object the write and COV checks may change: --test-object, else the first AV, BV or MSV (never an
    /// output: outputs move equipment) whose Priority_Array has 16 slots. Only asked for when consent was given.
    /// </summary>
    private async Task<ObjectIdentifier?> PickTestObjectAsync(CancellationToken ct)
    {
        if (_o.TestObject is { } named)
        {
            return named;
        }

        if (!_o.WriteTests)
        {
            return null;
        }

        foreach (var id in _read.Keys.Where(id => ValueTypes.Contains(id.Type)).OrderBy(id => Array.IndexOf(ValueTypes, id.Type)).ThenBy(id => id.Instance))
        {
            var pa = Value(id, PropertyIdentifier.PriorityArray) ?? (await OutcomeOrValueAsync(() => PriorityArrayAsync(id, ct)).ConfigureAwait(false)).Value;
            if (pa is { Count: 16 } && FreeSlot(pa) is not null)
            {
                return id;
            }
        }

        return null;
    }

    private async Task<IReadOnlyList<BacnetValue>> PriorityArrayAsync(ObjectIdentifier id, CancellationToken ct) =>
        await client.ReadPropertyAsync(_at, id, PropertyIdentifier.PriorityArray, null, ct).ConfigureAwait(false);

    /// <summary>The lowest-priority free slot from 16 up to 9 (1–8 are for life safety and manual operators).</summary>
    private static byte? FreeSlot(IReadOnlyList<BacnetValue> pa)
    {
        for (var slot = 16; slot >= 9; slot--)
        {
            if (slot <= pa.Count && pa[slot - 1] is BacnetValue.NullValue)
            {
                return (byte)slot;
            }
        }

        return null;
    }

    /// <summary>A value different from <paramref name="current"/>, by at least <paramref name="increment"/> for analogs.</summary>
    private BacnetValue OtherValue(ObjectIdentifier id, BacnetValue? current, float increment) => (id.Type, current) switch
    {
        (ObjectType.AnalogInput or ObjectType.AnalogOutput or ObjectType.AnalogValue, BacnetValue.RealValue r) => BacnetValue.Real(r.Value + Math.Max(1f, increment * 2)),
        (ObjectType.AnalogInput or ObjectType.AnalogOutput or ObjectType.AnalogValue, _) => BacnetValue.Real(1f),
        (ObjectType.BinaryInput or ObjectType.BinaryOutput or ObjectType.BinaryValue, BacnetValue.EnumeratedValue e) => BacnetValue.Enumerated(e.Value == 0 ? 1u : 0u),
        (ObjectType.BinaryInput or ObjectType.BinaryOutput or ObjectType.BinaryValue, _) => BacnetValue.Enumerated(1),
        (_, BacnetValue.UnsignedValue u) => BacnetValue.Unsigned((u.Value % Math.Max(2u, UnsignedOf(id, PropertyIdentifier.NumberOfStates) ?? 2u)) + 1),
        _ => BacnetValue.Unsigned(1),
    };

    private async Task<float> CovIncrementAsync(ObjectIdentifier id, CancellationToken ct)
    {
        try
        {
            return await client.ReadPropertyAsync(_at, id, PropertyIdentifier.CovIncrement, null, ct).ConfigureAwait(false) is [BacnetValue.RealValue r] ? r.Value : 0f;
        }
        catch (BacnetServiceException)
        {
            return 0f;
        }
    }

    // ---- commandable ----------------------------------------------------------------------------

    private async Task CommandableAsync(ObjectIdentifier? test, CancellationToken ct)
    {
        const string Ref = "135 §19.2";
        _log.Start();
        if (!_o.WriteTests)
        {
            _log.Skip("commandable.priority-array", Cmd, "Commanding and relinquishing through the priority array", Ref, "Needs --write-tests.");
            _log.Skip("errors.invalid-data-type", Err, "Writing the wrong datatype", "135 §15.9.1.3.1", "Needs --write-tests.");
            return;
        }

        if (test is not { } id)
        {
            _log.Skip("commandable.priority-array", Cmd, "Commanding and relinquishing through the priority array", Ref, "No commandable value object (name one with --test-object).");
            _log.Skip("errors.invalid-data-type", Err, "Writing the wrong datatype", "135 §15.9.1.3.1", "No commandable test object.");
            return;
        }

        var pa = await PriorityArrayAsync(id, ct).ConfigureAwait(false);
        if (FreeSlot(pa) is not { } slot)
        {
            _log.Skip("commandable.priority-array", Cmd, $"Commanding {Name(id)}", Ref, "Priorities 9–16 are all in use; not touching them.");
            return;
        }

        // Wrong datatype at the free slot: must be refused; relinquished at once if taken.
        _log.Start();
        var wrong = await OutcomeAsync(() => client.WritePropertyAsync(_at, id, PropertyIdentifier.PresentValue, [BacnetValue.String("not a number")], slot, null, ct)).ConfigureAwait(false);
        if (wrong is BacnetServiceException { BasicError: { Class: ErrorClass.Property, Code: ErrorCode.InvalidDataType } })
        {
            _log.Pass("errors.invalid-data-type", Err, $"Writing a CharacterString to {Name(id)} Present_Value", "135 §15.9.1.3.1", "error property/invalid-data-type");
        }
        else
        {
            _log.Fail("errors.invalid-data-type", Err, $"Writing a CharacterString to {Name(id)} Present_Value", "135 §15.9.1.3.1", $"expected error property/invalid-data-type, got {Describe(wrong)}");
            if (wrong is null)
            {
                await OutcomeAsync(() => client.WritePropertyAsync(_at, id, PropertyIdentifier.PresentValue, [BacnetValue.Null], slot, null, CancellationToken.None)).ConfigureAwait(false);
            }
        }

        _log.Start();
        var problems = new List<string>();
        var current = First(await client.ReadPropertyAsync(_at, id, PropertyIdentifier.PresentValue, null, ct).ConfigureAwait(false));
        var value = OtherValue(id, current, 0);
        try
        {
            await client.WritePropertyAsync(_at, id, PropertyIdentifier.PresentValue, [value], slot, null, ct).ConfigureAwait(false);
            pa = await PriorityArrayAsync(id, ct).ConfigureAwait(false);
            if (!Equals((pa.Count >= slot ? pa[slot - 1] : null), value))
            {
                problems.Add($"Priority_Array[{slot}] is {(pa.Count >= slot ? pa[slot - 1] : null)} after writing {value} at priority {slot}");
            }

            var winner = pa.Select((v, i) => (v, i)).FirstOrDefault(x => x.v is not BacnetValue.NullValue);
            var pv = First(await client.ReadPropertyAsync(_at, id, PropertyIdentifier.PresentValue, null, ct).ConfigureAwait(false));
            if (winner.v is not null && !Equals(pv, winner.v))
            {
                problems.Add($"Present_Value is {pv}, the highest active priority ({winner.i + 1}) holds {winner.v}");
            }

            if (_revision >= 17)
            {
                var ccp = await OutcomeOrValueAsync(() => client.ReadPropertyAsync(_at, id, PropertyIdentifier.CurrentCommandPriority, null, ct)).ConfigureAwait(false);
                if (ccp.Value is not [BacnetValue.UnsignedValue u] || (int)u.Value != winner.i + 1)
                {
                    problems.Add($"Current_Command_Priority is {(ccp.Value is { } v ? string.Join(",", v) : Describe(ccp.Error))}, expected {winner.i + 1}");
                }
            }

            await client.WritePropertyAsync(_at, id, PropertyIdentifier.PresentValue, [BacnetValue.Null], slot, null, ct).ConfigureAwait(false);
            pa = await PriorityArrayAsync(id, ct).ConfigureAwait(false);
            if ((pa.Count >= slot ? pa[slot - 1] : null) is not BacnetValue.NullValue)
            {
                problems.Add($"Priority_Array[{slot}] is {(pa.Count >= slot ? pa[slot - 1] : null)} after relinquishing");
            }

            if (pa.All(v => v is BacnetValue.NullValue))
            {
                var rd = First(await client.ReadPropertyAsync(_at, id, PropertyIdentifier.RelinquishDefault, null, ct).ConfigureAwait(false));
                pv = First(await client.ReadPropertyAsync(_at, id, PropertyIdentifier.PresentValue, null, ct).ConfigureAwait(false));
                if (!Equals(pv, rd))
                {
                    problems.Add($"with every priority free, Present_Value is {pv}, Relinquish_Default {rd}");
                }
            }
        }
        catch (Exception ex) when (ex is BacnetServiceException or TimeoutException)
        {
            problems.Add($"{Describe(ex)} while commanding at priority {slot}");
        }
        finally
        {
            await OutcomeAsync(() => client.WritePropertyAsync(_at, id, PropertyIdentifier.PresentValue, [BacnetValue.Null], slot, null, CancellationToken.None)).ConfigureAwait(false);
        }

        _log.Expect("commandable.priority-array", Cmd, $"Commanding {Name(id)} at priority {slot} and relinquishing it", Ref, problems, $"wrote {value}, then NULL");
    }

    // ---- COV ------------------------------------------------------------------------------------

    private async Task CovAsync(ObjectIdentifier? test, CancellationToken ct)
    {
        const string Ref = "135 §13.1, §13.14";
        _log.Start();
        if (!Claims(5) && !_worked.Contains(5))
        {
            foreach (var id in new[] { "cov.initial", "cov.change", "cov.lifetime" })
            {
                _log.Skip(id, Cov, "SubscribeCOV", Ref, "SubscribeCOV is not supported.");
            }

            return;
        }

        var obj = test ?? _read.Keys.FirstOrDefault(id => id.Type is ObjectType.AnalogInput or ObjectType.AnalogValue or ObjectType.BinaryInput or ObjectType.BinaryValue or ObjectType.MultiStateInput or ObjectType.MultiStateValue);
        if (obj.Type == ObjectType.Device || !_read.ContainsKey(obj) && test is null)
        {
            _log.Skip("cov.initial", Cov, "SubscribeCOV", Ref, "No object with a Present_Value to subscribe to.");
            return;
        }

        var notes = new ConcurrentQueue<(DateTime At, CovNotification N)>();
        void OnUnconfirmed(UnconfirmedReceived u)
        {
            if (u.Decoded is CovNotification n && n.InitiatingDevice == _device)
            {
                notes.Enqueue((DateTime.UtcNow, n));
            }
        }

        async Task<CovNotification?> WaitAsync(uint pid, DateTime after, Func<CovNotification, bool>? match = null)
        {
            var until = DateTime.UtcNow + _o.Wait;
            while (DateTime.UtcNow < until)
            {
                if (notes.FirstOrDefault(x => x.At >= after && x.N.SubscriberProcessId == pid && (match?.Invoke(x.N) ?? true)) is { N: { } hit })
                {
                    return hit;
                }

                await Task.Delay(50, ct).ConfigureAwait(false);
            }

            return null;
        }

        Task SubscribeAsync(uint pid, uint? lifetime) =>
            client.SendConfirmedAsync(_at, ConfirmedService.SubscribeCov, ServiceCodec.Encode(new SubscribeCovRequest(pid, obj, lifetime is null ? null : false, lifetime)), ct);

        const uint Main = 0xB7C0, Short = 0xB7C1;
        client.UnconfirmedRequestReceived += OnUnconfirmed;
        try
        {
            var start = DateTime.UtcNow;
            var subscribed = await OutcomeAsync(() => SubscribeAsync(Main, 60)).ConfigureAwait(false);
            if (subscribed is not null)
            {
                _log.Fail("cov.initial", Cov, $"SubscribeCOV to {Name(obj)}", Ref, $"subscription refused: {Describe(subscribed)}");
                return;
            }

            var initial = await WaitAsync(Main, start).ConfigureAwait(false);
            var initialProblems = new List<string>();
            if (initial is null)
            {
                initialProblems.Add($"no notification within {_o.Wait.TotalSeconds:0} s of subscribing");
            }
            else
            {
                foreach (var p in new[] { PropertyIdentifier.PresentValue, PropertyIdentifier.StatusFlags })
                {
                    if (initial.Values.All(v => v.Property != p))
                    {
                        initialProblems.Add($"the notification has no {BacnetNames.Of(p)}");
                    }
                }

                if (initial.MonitoredObject != obj)
                {
                    initialProblems.Add($"the notification is for {Name(initial.MonitoredObject)}");
                }

                if (initial.TimeRemaining is 0 or > 60)
                {
                    initialProblems.Add($"Time_Remaining {initial.TimeRemaining} s for a 60 s subscription");
                }
            }

            _log.Expect("cov.initial", Cov, $"Subscribing to {Name(obj)} sends a first notification with Present_Value and Status_Flags", Ref, initialProblems);

            _log.Start();
            var pa = ObjectRequirements.CommandableTypes.Contains(obj.Type) ? await OutcomeOrValueAsync(() => PriorityArrayAsync(obj, ct)).ConfigureAwait(false) : default;
            if (!_o.WriteTests || pa.Value is null || FreeSlot(pa.Value) is not { } slot)
            {
                var why = !_o.WriteTests ? "Needs --write-tests." : "The COV object is not commandable at a free priority 9–16.";
                _log.Skip("cov.change", Cov, "A change beyond COV_Increment is notified", Ref, why);
                _log.Skip("cov.lifetime", Cov, "An expired subscription sends nothing", Ref, why);
            }
            else
            {
                // A short subscription that expires before the change.
                await OutcomeAsync(() => SubscribeAsync(Short, 2)).ConfigureAwait(false);
                await Task.Delay(TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);

                var increment = await CovIncrementAsync(obj, ct).ConfigureAwait(false);
                var current = First(await client.ReadPropertyAsync(_at, obj, PropertyIdentifier.PresentValue, null, ct).ConfigureAwait(false));
                var value = OtherValue(obj, current, increment);
                var changed = DateTime.UtcNow;
                try
                {
                    await client.WritePropertyAsync(_at, obj, PropertyIdentifier.PresentValue, [value], slot, null, ct).ConfigureAwait(false);
                    var change = await WaitAsync(Main, changed, n => n.Values.Any(v => v.Property == PropertyIdentifier.PresentValue && v.Value is [var x] && Equals(x, value))).ConfigureAwait(false);
                    _log.Expect("cov.change", Cov, $"Changing {Name(obj)} by more than COV_Increment ({increment}) is notified", Ref,
                        change is null ? [$"no notification with Present_Value {value} within {_o.Wait.TotalSeconds:0} s"] : []);

                    _log.Start();
                    var late = notes.Where(x => x.At >= changed && x.N.SubscriberProcessId == Short).ToList();
                    _log.Expect("cov.lifetime", Cov, "A subscription whose lifetime ran out gets no notifications", "135 §13.14.1.1.4",
                        late.Count > 0 ? [$"{late.Count} notifications for a 2 s subscription after 3 s"] : []);
                }
                finally
                {
                    await OutcomeAsync(() => client.WritePropertyAsync(_at, obj, PropertyIdentifier.PresentValue, [BacnetValue.Null], slot, null, CancellationToken.None)).ConfigureAwait(false);
                }
            }

            _log.Start();
            var cancelled = await OutcomeAsync(() => SubscribeAsync(Main, null)).ConfigureAwait(false);
            _log.Expect("cov.cancel", Cov, "Cancelling a subscription is acknowledged", "135 §13.14.1.1.3", cancelled is null ? [] : [Describe(cancelled)]);
        }
        finally
        {
            client.UnconfirmedRequestReceived -= OnUnconfirmed;
        }
    }

    // ---- DCC ------------------------------------------------------------------------------------

    private async Task DccAsync(CancellationToken ct)
    {
        const string Ref = "135 §16.1";
        _log.Start();
        if (!_o.DccTest)
        {
            _log.Skip("dcc.disable-enable", Dcc, "DeviceCommunicationControl disable and enable", Ref, "Needs --dcc-test (the device stops answering for a moment).");
            return;
        }

        if (!Claims(17))
        {
            _log.Skip("dcc.disable-enable", Dcc, "DeviceCommunicationControl", Ref, "DeviceCommunicationControl is not claimed.");
            return;
        }

        var password = _o.Password is { } pw ? BacnetCharacterString.Utf8(pw) : null;
        Task SendDcc(EnableDisable state, ushort? minutes, BacnetCharacterString? pass, CancellationToken ct) =>
            client.SendConfirmedAsync(_at, ConfirmedService.DeviceCommunicationControl, ServiceCodec.Encode(new DeviceCommunicationControlRequest(minutes, state, pass)), ct);

        if (password is not null)
        {
            // Enable with a wrong password: harmless, and must be refused.
            await ExpectErrorAsync("dcc.wrong-password", Dcc, "DCC with a wrong password is refused", Ref, ErrorClass.Security, ErrorCode.PasswordFailure,
                () => SendDcc(EnableDisable.Enable, null, BacnetCharacterString.Utf8(_o.Password + "-wrong"), ct)).ConfigureAwait(false);
        }
        else
        {
            _log.Skip("dcc.wrong-password", Dcc, "DCC with a wrong password", Ref, "No --password given.");
        }

        _log.Start();
        var problems = new List<string>();
        try
        {
            // One minute: the device enables itself again even if we never get to.
            var disabled = await OutcomeAsync(() => SendDcc(EnableDisable.Disable, 1, password, ct)).ConfigureAwait(false);
            if (disabled is not null)
            {
                problems.Add($"disable: {Describe(disabled)}");
            }
            else
            {
                var silent = await OutcomeAsync(() => client.ReadPropertyAsync(_at, _device, PropertyIdentifier.ObjectName, null, ct)).ConfigureAwait(false);
                if (silent is not TimeoutException)
                {
                    problems.Add($"while disabled, ReadProperty got {Describe(silent)} (it must be ignored)");
                }
            }
        }
        finally
        {
            // Also when the run is cancelled: never leave the device silent.
            var enabled = await OutcomeAsync(() => SendDcc(EnableDisable.Enable, null, password, CancellationToken.None)).ConfigureAwait(false);
            if (enabled is not null)
            {
                problems.Add($"enable: {Describe(enabled)}");
            }
        }

        var after = await OutcomeAsync(() => client.ReadPropertyAsync(_at, _device, PropertyIdentifier.ObjectName, null, ct)).ConfigureAwait(false);
        if (after is not null)
        {
            problems.Add($"after enabling, ReadProperty got {Describe(after)}");
        }

        _log.Expect("dcc.disable-enable", Dcc, "DCC disable silences the device; enable brings it back", Ref, problems);
    }

    private static BacnetValue? First(IReadOnlyList<BacnetValue> v) => v.Count > 0 ? v[0] : null;
}
