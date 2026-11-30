using Cdax.Conduit.Security;
using Microsoft.Extensions.Time.Testing;

namespace Cdax.Conduit.Tests.Security;

public sealed class ConduitRateLimiterTests
{
    private static readonly ConduitPrincipal _alice = new("alice", ConduitPrincipalKind.Human);
    private static readonly ConduitPrincipal _bob = new("bob", ConduitPrincipalKind.Human);

    private static FakeTimeProvider NewClock() => new(new DateTimeOffset(2026, 11, 30, 0, 0, 0, TimeSpan.Zero));

    private static ConduitRateLimitPolicy Tight(ConduitRouteClass route, int limit, int seconds, int globalMultiplier = 10) =>
        ConduitRateLimitPolicy.Shipped.With(route, new ConduitRateLimit(limit, TimeSpan.FromSeconds(seconds))) with { GlobalMultiplier = globalMultiplier };

    private sealed class Counter : IConduitLimitCounter
    {
        public List<(ConduitLimitEventKind Kind, ConduitRouteClass? Route, ConduitLimitScope Scope)> Events { get; } = [];

        public void Count(ConduitLimitEventKind kind, ConduitRouteClass? route, ConduitLimitScope scope) => Events.Add((kind, route, scope));
    }

    [Fact]
    public void Shipped_policy_is_valid_and_within_the_floor()
    {
        Assert.Empty(ConduitRateLimitPolicy.Shipped.Validate());
        Assert.Empty(ConduitRateLimitPolicy.Shipped.ValidateAgainstFloor());
    }

    [Fact]
    public void Constructor_refuses_a_rate_above_the_route_ceiling()
    {
        var loose = ConduitRateLimitPolicy.Shipped.With(ConduitRouteClass.SignIn, new ConduitRateLimit(100, TimeSpan.FromSeconds(1)));

        Assert.Throws<ArgumentException>(() => new ConduitRateLimiter(loose));
    }

    [Fact]
    public void Constructor_refuses_a_global_multiplier_above_the_floor()
    {
        var loose = ConduitRateLimitPolicy.Shipped with { GlobalMultiplier = ConduitRateFloor.GlobalMultiplier + 1 };

        Assert.Throws<ArgumentException>(() => new ConduitRateLimiter(loose));
    }

    [Fact]
    public void Constructor_refuses_a_non_positive_limit()
    {
        var invalid = ConduitRateLimitPolicy.Shipped.With(ConduitRouteClass.Read, new ConduitRateLimit(0, TimeSpan.FromSeconds(1)));

        Assert.Throws<ArgumentException>(() => new ConduitRateLimiter(invalid));
    }

    [Fact]
    public void Clamped_pulls_every_value_back_to_the_floor()
    {
        var loose = ConduitRateLimitPolicy.Shipped
            .With(ConduitRouteClass.SignIn, new ConduitRateLimit(100, TimeSpan.FromSeconds(1)))
            .With(ConduitRouteClass.Read, new ConduitRateLimit(0, TimeSpan.Zero)) with
        { GlobalMultiplier = 1000 };

        var clamped = loose.Clamped();

        Assert.Empty(clamped.Validate());
        Assert.Empty(clamped.ValidateAgainstFloor());
        Assert.Equal(ConduitRateFloor.GlobalMultiplier, clamped.GlobalMultiplier);
        Assert.Equal(ConduitRateLimitPolicy.DefaultLimit(ConduitRouteClass.Read), clamped.SourceLimit(ConduitRouteClass.Read));
    }

    [Fact]
    public void Burst_up_to_the_limit_is_allowed_then_denied_with_retry_after()
    {
        var clock = NewClock();
        var limiter = new ConduitRateLimiter(Tight(ConduitRouteClass.Write, 3, 3), clock);
        var request = new ConduitRateRequest(ConduitRouteClass.Write, _alice, "203.0.113.1");

        for (var i = 0; i < 3; i++)
        {
            Assert.True(limiter.TryAcquire(request).IsAllowed);
        }

        var denied = limiter.TryAcquire(request);

        Assert.False(denied.IsAllowed);
        Assert.Equal(ConduitDenyReason.RateLimited, denied.Reason);
        Assert.Equal(TimeSpan.FromSeconds(1), denied.RetryAfter);
    }

    [Fact]
    public void Tokens_refill_over_time_and_retry_at_retry_after_succeeds()
    {
        var clock = NewClock();
        var limiter = new ConduitRateLimiter(Tight(ConduitRouteClass.Write, 3, 3), clock);
        var request = new ConduitRateRequest(ConduitRouteClass.Write, _alice, "203.0.113.1");
        for (var i = 0; i < 3; i++)
        {
            limiter.TryAcquire(request);
        }

        var denied = limiter.TryAcquire(request);
        clock.Advance(denied.RetryAfter);

        Assert.True(limiter.TryAcquire(request).IsAllowed);
        Assert.False(limiter.TryAcquire(request).IsAllowed);
    }

    [Fact]
    public void Refill_never_exceeds_capacity()
    {
        var clock = NewClock();
        var limiter = new ConduitRateLimiter(Tight(ConduitRouteClass.Write, 2, 2), clock);
        var request = new ConduitRateRequest(ConduitRouteClass.Write, _alice, "203.0.113.1");
        limiter.TryAcquire(request);
        clock.Advance(TimeSpan.FromHours(1));

        Assert.True(limiter.TryAcquire(request).IsAllowed);
        Assert.True(limiter.TryAcquire(request).IsAllowed);
        Assert.False(limiter.TryAcquire(request).IsAllowed);
    }

    [Fact]
    public void Per_principal_buckets_are_independent_per_source()
    {
        var clock = NewClock();
        var limiter = new ConduitRateLimiter(Tight(ConduitRouteClass.Write, 1, 10), clock);

        Assert.True(limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.Write, _alice, null)).IsAllowed);
        Assert.False(limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.Write, _alice, null)).IsAllowed);
        Assert.True(limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.Write, _bob, null)).IsAllowed);
    }

    [Fact]
    public void Per_address_buckets_are_independent_per_source()
    {
        var clock = NewClock();
        var limiter = new ConduitRateLimiter(Tight(ConduitRouteClass.Write, 1, 10), clock);

        Assert.True(limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.Write, null, "203.0.113.1")).IsAllowed);
        Assert.False(limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.Write, null, "203.0.113.1")).IsAllowed);
        Assert.True(limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.Write, null, "203.0.113.2")).IsAllowed);
    }

    [Fact]
    public void Principal_cannot_dodge_its_bucket_by_changing_address()
    {
        var clock = NewClock();
        var limiter = new ConduitRateLimiter(Tight(ConduitRouteClass.Write, 1, 10), clock);

        Assert.True(limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.Write, _alice, "203.0.113.1")).IsAllowed);
        Assert.False(limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.Write, _alice, "203.0.113.2")).IsAllowed);
    }

    [Fact]
    public void Global_bucket_caps_all_sources_together()
    {
        var clock = NewClock();
        var limiter = new ConduitRateLimiter(Tight(ConduitRouteClass.WebhookIngress, 1, 10, globalMultiplier: 2), clock);

        Assert.True(limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.WebhookIngress, null, "198.51.100.1")).IsAllowed);
        Assert.True(limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.WebhookIngress, null, "198.51.100.2")).IsAllowed);

        var denied = limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.WebhookIngress, null, "198.51.100.3"));

        Assert.False(denied.IsAllowed);
    }

    [Fact]
    public void A_denied_request_costs_no_tokens_in_other_buckets()
    {
        var clock = NewClock();
        var limiter = new ConduitRateLimiter(Tight(ConduitRouteClass.Write, 1, 10, globalMultiplier: 5), clock);
        limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.Write, _alice, null));
        for (var i = 0; i < 20; i++)
        {
            Assert.False(limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.Write, _alice, null)).IsAllowed);
        }

        // Alice's denied calls did not drain the global bucket, so four other principals still fit (global capacity 5, one used).
        for (var i = 0; i < 4; i++)
        {
            Assert.True(limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.Write, new ConduitPrincipal($"u{i}", ConduitPrincipalKind.Human), null)).IsAllowed);
        }
    }

    [Fact]
    public void Route_classes_have_separate_buckets()
    {
        var clock = NewClock();
        var policy = Tight(ConduitRouteClass.Write, 1, 10);
        var limiter = new ConduitRateLimiter(policy, clock);

        Assert.True(limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.Write, _alice, null)).IsAllowed);
        Assert.False(limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.Write, _alice, null)).IsAllowed);
        Assert.True(limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.Read, _alice, null)).IsAllowed);
    }

    [Fact]
    public void Every_denial_is_counted_with_route_and_scope()
    {
        var clock = NewClock();
        var counter = new Counter();
        var limiter = new ConduitRateLimiter(Tight(ConduitRouteClass.Write, 1, 10), clock, counter);
        var request = new ConduitRateRequest(ConduitRouteClass.Write, _alice, null);
        limiter.TryAcquire(request);

        limiter.TryAcquire(request);
        limiter.TryAcquire(request);

        Assert.Equal(2, counter.Events.Count);
        Assert.All(counter.Events, e =>
        {
            Assert.Equal(ConduitLimitEventKind.RateLimited, e.Kind);
            Assert.Equal(ConduitRouteClass.Write, e.Route);
        });
    }

    [Fact]
    public void A_counter_that_throws_does_not_change_the_decision()
    {
        var clock = NewClock();
        var limiter = new ConduitRateLimiter(Tight(ConduitRouteClass.Write, 1, 10), clock, new ThrowingCounter());
        var request = new ConduitRateRequest(ConduitRouteClass.Write, _alice, null);
        limiter.TryAcquire(request);

        Assert.False(limiter.TryAcquire(request).IsAllowed);
    }

    [Fact]
    public void Full_state_table_fails_closed_for_new_sources_and_counts_it()
    {
        var clock = NewClock();
        var counter = new Counter();
        var policy = Tight(ConduitRouteClass.Read, 5, 1) with { MaxTrackedBuckets = 3 };
        var limiter = new ConduitRateLimiter(policy, clock, counter);

        Assert.True(limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.Read, null, "a")).IsAllowed);
        Assert.True(limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.Read, null, "b")).IsAllowed);
        var refused = limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.Read, null, "c"));

        Assert.False(refused.IsAllowed);
        Assert.Contains(counter.Events, e => e.Kind == ConduitLimitEventKind.StateTableFull);
        Assert.True(limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.Read, null, "a")).IsAllowed);
    }

    [Fact]
    public void Idle_buckets_are_pruned_once_full()
    {
        var clock = NewClock();
        var limiter = new ConduitRateLimiter(ConduitRateLimitPolicy.Shipped, clock);
        limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.Read, _alice, "203.0.113.1"));
        Assert.Equal(3, limiter.TrackedBucketCount);

        clock.Advance(TimeSpan.FromMinutes(5));
        limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.Write, _bob, null));

        Assert.Equal(2, limiter.TrackedBucketCount);
    }

    [Fact]
    public void Empty_principal_id_is_rejected()
    {
        var limiter = new ConduitRateLimiter(ConduitRateLimitPolicy.Shipped, NewClock());

        Assert.Throws<ArgumentException>(() => limiter.TryAcquire(new ConduitRateRequest(ConduitRouteClass.Read, new ConduitPrincipal(string.Empty, ConduitPrincipalKind.Human), null)));
    }

    private sealed class ThrowingCounter : IConduitLimitCounter
    {
        public void Count(ConduitLimitEventKind kind, ConduitRouteClass? route, ConduitLimitScope scope) => throw new InvalidOperationException("counter down");
    }
}
