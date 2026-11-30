using Cdax.Conduit.Security;
using Microsoft.Extensions.Time.Testing;

namespace Cdax.Conduit.Tests.Security;

public sealed class ConduitAuthLockoutTests
{
    private const string _address = "203.0.113.7";

    private static readonly ConduitPrincipal _alice = new("alice", ConduitPrincipalKind.Human);
    private static readonly ConduitPrincipal _owner = new("owner", ConduitPrincipalKind.Human, IsOwner: true);
    private static readonly ConduitPrincipal _agent = new("agent-1", ConduitPrincipalKind.Agent);

    private static FakeTimeProvider NewClock() => new(new DateTimeOffset(2026, 11, 30, 0, 0, 0, TimeSpan.Zero));

    private static ConduitLockoutPolicy Policy(int threshold = 3, int windowMinutes = 15, int baseMinutes = 15, int capMinutes = 60) => new()
    {
        Threshold = threshold,
        Window = TimeSpan.FromMinutes(windowMinutes),
        BaseLockout = TimeSpan.FromMinutes(baseMinutes),
        Cap = TimeSpan.FromMinutes(capMinutes),
    };

    private static void Fail(ConduitAuthLockout lockout, ConduitPrincipal account, string? address, int times, bool recovery = false)
    {
        for (var i = 0; i < times; i++)
        {
            lockout.RecordResult(new ConduitSignInAttempt(account, address, recovery), success: false);
        }
    }

    private sealed class Ports : IConduitLockoutAudit, IConduitOwnerNotifier, IConduitLimitCounter
    {
        public List<ConduitLockoutEvent> Audit { get; } = [];

        public List<ConduitLockoutEvent> Notified { get; } = [];

        public List<ConduitLimitEventKind> Counted { get; } = [];

        public void Record(ConduitLockoutEvent lockoutEvent) => Audit.Add(lockoutEvent);

        public void OwnerAccountLocked(ConduitLockoutEvent lockoutEvent) => Notified.Add(lockoutEvent);

        public void Count(ConduitLimitEventKind kind, ConduitRouteClass? route, ConduitLimitScope scope) => Counted.Add(kind);
    }

    private static ConduitAuthLockout New(FakeTimeProvider clock, ConduitLockoutPolicy? policy = null, Ports? ports = null) =>
        new(policy ?? Policy(), clock, ports, ports, ports);

    [Fact]
    public void Shipped_defaults_match_doc_49()
    {
        var shipped = ConduitLockoutPolicy.Shipped;

        Assert.Equal(5, shipped.Threshold);
        Assert.Equal(TimeSpan.FromMinutes(15), shipped.Window);
        Assert.Equal(TimeSpan.FromMinutes(15), shipped.BaseLockout);
        Assert.Equal(TimeSpan.FromHours(24), shipped.Cap);
        Assert.Empty(shipped.Validate());
        Assert.Empty(shipped.ValidateAgainstFloor());
    }

    [Fact]
    public void Floor_refuses_a_threshold_above_ten_a_missing_backoff_and_a_cap_above_24_hours()
    {
        Assert.NotEmpty((ConduitLockoutPolicy.Shipped with { Threshold = 11 }).ValidateAgainstFloor());
        Assert.NotEmpty((ConduitLockoutPolicy.Shipped with { BaseLockout = TimeSpan.Zero }).Validate());
        Assert.NotEmpty((ConduitLockoutPolicy.Shipped with { Cap = TimeSpan.FromHours(25) }).ValidateAgainstFloor());
        Assert.Empty((ConduitLockoutPolicy.Shipped with { Threshold = 10, Cap = TimeSpan.FromHours(24) }).ValidateAgainstFloor());
    }

    [Fact]
    public void Constructor_refuses_values_past_the_floor()
    {
        Assert.Throws<ArgumentException>(() => new ConduitAuthLockout(ConduitLockoutPolicy.Shipped with { Threshold = 11 }));
        Assert.Throws<ArgumentException>(() => new ConduitAuthLockout(ConduitLockoutPolicy.Shipped with { Cap = TimeSpan.FromHours(48) }));
        Assert.Throws<ArgumentException>(() => new ConduitAuthLockout(ConduitLockoutPolicy.Shipped with { BaseLockout = TimeSpan.Zero }));
    }

    [Fact]
    public void Clamped_pulls_values_back_to_the_floor_and_restores_the_backoff()
    {
        var loose = ConduitLockoutPolicy.Shipped with { Threshold = 99, Cap = TimeSpan.FromDays(30), BaseLockout = TimeSpan.Zero };

        var clamped = loose.Clamped();

        Assert.Empty(clamped.Validate());
        Assert.Empty(clamped.ValidateAgainstFloor());
        Assert.Equal(ConduitAccessFloor.MaxFailureThreshold, clamped.Threshold);
        Assert.Equal(ConduitAccessFloor.MaxLockoutCap, clamped.Cap);
        Assert.True(clamped.BaseLockout > TimeSpan.Zero);
    }

    [Fact]
    public void Failures_below_the_threshold_do_not_lock()
    {
        var lockout = New(NewClock());

        Fail(lockout, _alice, _address, 2);

        Assert.True(lockout.CheckSignIn(new ConduitSignInAttempt(_alice, _address)).IsAllowed);
    }

    [Fact]
    public void Threshold_failures_lock_the_account_for_the_base_period()
    {
        var clock = NewClock();
        var lockout = New(clock);

        Fail(lockout, _alice, _address, 2);
        var third = lockout.RecordResult(new ConduitSignInAttempt(_alice, _address), success: false);

        Assert.False(third.IsAllowed);
        Assert.Equal(ConduitDenyReason.LockedOut, third.Reason);
        Assert.Equal(TimeSpan.FromMinutes(15), third.RetryAfter);
        Assert.False(lockout.CheckSignIn(new ConduitSignInAttempt(_alice, "198.51.100.9")).IsAllowed);
    }

    [Fact]
    public void Lock_ends_after_the_base_period()
    {
        var clock = NewClock();
        var lockout = New(clock);
        Fail(lockout, _alice, _address, 3);

        clock.Advance(TimeSpan.FromMinutes(15));

        Assert.True(lockout.CheckSignIn(new ConduitSignInAttempt(_alice, "198.51.100.9")).IsAllowed);
    }

    [Fact]
    public void Backoff_doubles_on_each_repeat_and_stops_at_the_cap()
    {
        var clock = NewClock();
        var lockout = New(clock, Policy(threshold: 1, baseMinutes: 15, capMinutes: 60));
        var attempt = new ConduitSignInAttempt(_alice, null);
        var lengths = new List<TimeSpan>();

        for (var i = 0; i < 5; i++)
        {
            var locked = lockout.RecordResult(attempt, success: false);
            lengths.Add(locked.RetryAfter);
            clock.Advance(locked.RetryAfter);
        }

        Assert.Equal(
            [TimeSpan.FromMinutes(15), TimeSpan.FromMinutes(30), TimeSpan.FromMinutes(60), TimeSpan.FromMinutes(60), TimeSpan.FromMinutes(60)],
            lengths);
    }

    [Fact]
    public void Shipped_cap_never_exceeds_24_hours_however_many_repeats()
    {
        var clock = NewClock();
        var lockout = new ConduitAuthLockout(ConduitLockoutPolicy.Shipped with { Threshold = 1 }, clock);
        var attempt = new ConduitSignInAttempt(_alice, null);
        var longest = TimeSpan.Zero;

        for (var i = 0; i < 40; i++)
        {
            var locked = lockout.RecordResult(attempt, success: false);
            longest = locked.RetryAfter > longest ? locked.RetryAfter : longest;
            clock.Advance(locked.RetryAfter);
        }

        Assert.Equal(TimeSpan.FromHours(24), longest);
    }

    [Fact]
    public void Failures_outside_the_window_are_forgotten()
    {
        var clock = NewClock();
        var lockout = New(clock);
        Fail(lockout, _alice, _address, 2);

        clock.Advance(TimeSpan.FromMinutes(16));
        Fail(lockout, _alice, _address, 2);

        Assert.True(lockout.CheckSignIn(new ConduitSignInAttempt(_alice, _address)).IsAllowed);
    }

    [Fact]
    public void Backoff_level_resets_after_a_quiet_cap_period()
    {
        var clock = NewClock();
        var lockout = New(clock, Policy(threshold: 1, baseMinutes: 15, capMinutes: 60));
        var attempt = new ConduitSignInAttempt(_alice, null);
        var first = lockout.RecordResult(attempt, success: false);
        clock.Advance(first.RetryAfter);
        var second = lockout.RecordResult(attempt, success: false);
        Assert.Equal(TimeSpan.FromMinutes(30), second.RetryAfter);

        clock.Advance(second.RetryAfter + TimeSpan.FromMinutes(60));
        var again = lockout.RecordResult(attempt, success: false);

        Assert.Equal(TimeSpan.FromMinutes(15), again.RetryAfter);
    }

    [Fact]
    public void Success_clears_the_account_counter_and_level()
    {
        var lockout = New(NewClock());
        Fail(lockout, _alice, null, 2);
        lockout.RecordResult(new ConduitSignInAttempt(_alice, null), success: true);

        Fail(lockout, _alice, null, 2);

        Assert.True(lockout.CheckSignIn(new ConduitSignInAttempt(_alice, null)).IsAllowed);
    }

    [Fact]
    public void Failures_are_counted_per_address_across_accounts()
    {
        var lockout = New(NewClock());

        Fail(lockout, new ConduitPrincipal("a", ConduitPrincipalKind.Human), _address, 1);
        Fail(lockout, new ConduitPrincipal("b", ConduitPrincipalKind.Human), _address, 1);
        Fail(lockout, new ConduitPrincipal("c", ConduitPrincipalKind.Human), _address, 1);

        Assert.False(lockout.CheckSignIn(new ConduitSignInAttempt(new ConduitPrincipal("d", ConduitPrincipalKind.Human), _address)).IsAllowed);
        Assert.True(lockout.CheckSignIn(new ConduitSignInAttempt(new ConduitPrincipal("d", ConduitPrincipalKind.Human), "198.51.100.9")).IsAllowed);
    }

    [Fact]
    public void A_valid_login_does_not_clear_the_address_counter()
    {
        var lockout = New(NewClock());
        var spray = new ConduitPrincipal("victim", ConduitPrincipalKind.Human);
        Fail(lockout, new ConduitPrincipal("x", ConduitPrincipalKind.Human), _address, 2);

        lockout.RecordResult(new ConduitSignInAttempt(spray, _address), success: true);
        Fail(lockout, new ConduitPrincipal("y", ConduitPrincipalKind.Human), _address, 1);

        Assert.False(lockout.CheckSignIn(new ConduitSignInAttempt(spray, _address)).IsAllowed);
    }

    [Fact]
    public void Failures_while_locked_do_not_lengthen_the_lock()
    {
        var clock = NewClock();
        var lockout = New(clock);
        Fail(lockout, _alice, _address, 3);

        Fail(lockout, _alice, _address, 10);
        clock.Advance(TimeSpan.FromMinutes(15));

        Assert.True(lockout.CheckSignIn(new ConduitSignInAttempt(_alice, _address)).IsAllowed);
    }

    [Fact]
    public void Agent_identities_are_never_locked_but_failures_are_counted()
    {
        var ports = new Ports();
        var lockout = New(NewClock(), ports: ports);

        Fail(lockout, _agent, _address, 50);

        Assert.True(lockout.CheckSignIn(new ConduitSignInAttempt(_agent, _address)).IsAllowed);
        Assert.Equal(50, ports.Counted.Count(k => k == ConduitLimitEventKind.AgentAuthFailure));
        Assert.Empty(ports.Audit);
        Assert.Equal(0, lockout.TrackedSubjectCount);
    }

    [Fact]
    public void Owner_recovery_is_never_locked_even_when_the_owner_account_is_locked()
    {
        var clock = NewClock();
        var lockout = New(clock);
        Fail(lockout, _owner, _address, 3);
        Assert.False(lockout.CheckSignIn(new ConduitSignInAttempt(_owner, _address)).IsAllowed);

        var recovery = new ConduitSignInAttempt(_owner, _address, IsOwnerRecovery: true);

        Assert.True(lockout.CheckSignIn(recovery).IsAllowed);
        Fail(lockout, _owner, _address, 20, recovery: true);
        Assert.True(lockout.CheckSignIn(recovery).IsAllowed);
    }

    [Fact]
    public void Successful_owner_recovery_lifts_the_lock_and_audits_the_unlock()
    {
        var ports = new Ports();
        var lockout = New(NewClock(), ports: ports);
        Fail(lockout, _owner, _address, 3);

        lockout.RecordResult(new ConduitSignInAttempt(_owner, _address, IsOwnerRecovery: true), success: true);

        Assert.Contains(ports.Audit, e => e is { Kind: ConduitLimitEventKind.Unlocked, Reason: "owner-recovery", Scope: ConduitLimitScope.Account });
        Assert.True(lockout.CheckSignIn(new ConduitSignInAttempt(_owner, "198.51.100.9")).IsAllowed);
    }

    [Fact]
    public void Lockout_is_audited_counted_and_a_human_lock_is_visible_to_the_audit_port()
    {
        var ports = new Ports();
        var lockout = New(NewClock(), ports: ports);

        Fail(lockout, _alice, _address, 3);

        Assert.Contains(ports.Audit, e => e is { Kind: ConduitLimitEventKind.LockoutStarted, Scope: ConduitLimitScope.Account, Subject: "alice", Level: 1 });
        Assert.Contains(ports.Audit, e => e is { Kind: ConduitLimitEventKind.LockoutStarted, Scope: ConduitLimitScope.Address });
        Assert.Contains(ConduitLimitEventKind.LockoutStarted, ports.Counted);
        Assert.Empty(ports.Notified);
    }

    [Fact]
    public void Owner_account_lockout_notifies_the_owner_and_address_lock_does_not()
    {
        var ports = new Ports();
        var lockout = New(NewClock(), ports: ports);

        Fail(lockout, _owner, _address, 3);

        var notice = Assert.Single(ports.Notified);
        Assert.Equal("owner", notice.Subject);
        Assert.Equal(ConduitLimitScope.Account, notice.Scope);
    }

    [Fact]
    public void Expiry_is_audited_as_an_unlock_on_the_next_touch()
    {
        var clock = NewClock();
        var ports = new Ports();
        var lockout = New(clock, ports: ports);
        Fail(lockout, _alice, _address, 3);

        clock.Advance(TimeSpan.FromMinutes(15));
        lockout.CheckSignIn(new ConduitSignInAttempt(_alice, _address));

        Assert.Contains(ports.Audit, e => e is { Kind: ConduitLimitEventKind.Unlocked, Reason: "expired", Scope: ConduitLimitScope.Account });
    }

    [Fact]
    public void Explicit_unlock_lifts_the_lock_and_audits_it()
    {
        var ports = new Ports();
        var lockout = New(NewClock(), ports: ports);
        Fail(lockout, _alice, null, 3);

        var lifted = lockout.Unlock("alice", "owner-approved");

        Assert.True(lifted);
        Assert.Contains(ports.Audit, e => e is { Kind: ConduitLimitEventKind.Unlocked, Reason: "owner-approved" });
        Assert.True(lockout.CheckSignIn(new ConduitSignInAttempt(_alice, null)).IsAllowed);
        Assert.False(lockout.Unlock("alice", "again"));
    }

    [Fact]
    public void Ports_that_throw_do_not_change_the_decision()
    {
        var lockout = new ConduitAuthLockout(Policy(), NewClock(), new ThrowingAudit(), new ThrowingAudit(), null);

        Fail(lockout, _owner, null, 3);

        Assert.False(lockout.CheckSignIn(new ConduitSignInAttempt(_owner, null)).IsAllowed);
    }

    [Fact]
    public void Full_state_table_fails_closed()
    {
        var lockout = new ConduitAuthLockout(Policy() with { MaxTrackedSubjects = 2 }, NewClock());

        var first = lockout.RecordResult(new ConduitSignInAttempt(_alice, null), success: false);
        var second = lockout.RecordResult(new ConduitSignInAttempt(new ConduitPrincipal("bob", ConduitPrincipalKind.Human), null), success: false);
        var third = lockout.RecordResult(new ConduitSignInAttempt(new ConduitPrincipal("carol", ConduitPrincipalKind.Human), null), success: false);

        Assert.True(first.IsAllowed);
        Assert.True(second.IsAllowed);
        Assert.False(third.IsAllowed);
    }

    [Fact]
    public void Idle_state_is_pruned()
    {
        var clock = NewClock();
        var lockout = New(clock);
        Fail(lockout, _alice, _address, 1);
        Assert.Equal(2, lockout.TrackedSubjectCount);

        clock.Advance(TimeSpan.FromMinutes(31));
        lockout.CheckSignIn(new ConduitSignInAttempt(_alice, _address));

        Assert.Equal(0, lockout.TrackedSubjectCount);
    }

    private sealed class ThrowingAudit : IConduitLockoutAudit, IConduitOwnerNotifier
    {
        public void Record(ConduitLockoutEvent lockoutEvent) => throw new InvalidOperationException("audit down");

        public void OwnerAccountLocked(ConduitLockoutEvent lockoutEvent) => throw new InvalidOperationException("notifier down");
    }
}
