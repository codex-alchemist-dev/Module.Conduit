using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Cdax.Conduit.Security;

/// <summary>
/// Token-bucket rate limiter keyed by principal, client address and route class, with a global bucket per route class
/// (doc 49 section 5). A request must pass every bucket that applies to it; tokens are taken only when all pass, so a
/// denied request costs nothing. Every denial is counted through <see cref="IConduitLimitCounter"/>. Fails closed: an
/// invalid or over-floor policy is refused at construction, an internal fault refuses the request, and a full state
/// table refuses new sources.
/// </summary>
public sealed class ConduitRateLimiter
{
    private readonly ConduitRateLimitPolicy _policy;
    private readonly TimeProvider _time;
    private readonly IConduitLimitCounter? _counter;
    private readonly ILogger _logger;
    private readonly Dictionary<(ConduitRouteClass Route, ConduitLimitScope Scope, string Key), Bucket> _buckets = new();
    private readonly Lock _gate = new();
    private DateTimeOffset _nextPrune;

    /// <summary>Creates a limiter. A policy that is invalid or looser than the floor is rejected.</summary>
    public ConduitRateLimiter(
        ConduitRateLimitPolicy policy,
        TimeProvider? timeProvider = null,
        IConduitLimitCounter? counter = null,
        ILogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(policy);

        var problems = policy.Validate().Concat(policy.ValidateAgainstFloor()).ToList();
        if (problems.Count > 0)
        {
            throw new ArgumentException(string.Join(' ', problems), nameof(policy));
        }

        _policy = policy;
        _time = timeProvider ?? TimeProvider.System;
        _counter = counter;
        _logger = logger ?? NullLogger.Instance;
        _nextPrune = _time.GetUtcNow() + TimeSpan.FromMinutes(1);
    }

    /// <summary>The policy this limiter enforces.</summary>
    public ConduitRateLimitPolicy Policy => _policy;

    /// <summary>Number of buckets held in memory. Diagnostic.</summary>
    public int TrackedBucketCount
    {
        get
        {
            lock (_gate)
            {
                return _buckets.Count;
            }
        }
    }

    /// <summary>
    /// Takes one token from every bucket that applies to the request, or refuses it. The decision carries the time until
    /// a retry can succeed, for the <c>Retry-After</c> header.
    /// </summary>
    public ConduitAccessDecision TryAcquire(ConduitRateRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Principal is { } principal)
        {
            ArgumentException.ThrowIfNullOrEmpty(principal.Id);
        }

        ConduitAccessDecision decision;
        ConduitLimitEventKind? eventKind;
        ConduitLimitScope eventScope;
        try
        {
            lock (_gate)
            {
                var now = _time.GetUtcNow();
                PruneIfDue(now);
                decision = Evaluate(request, now, out eventKind, out eventScope);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            ConduitLimitLog.LimiterFailed(_logger, ex);
            return ConduitAccessDecision.Denied(ConduitDenyReason.RateLimited, TimeSpan.FromSeconds(1));
        }

        if (eventKind is { } kind)
        {
            Count(kind, request.Route, eventScope);
        }

        return decision;
    }

    private ConduitAccessDecision Evaluate(ConduitRateRequest request, DateTimeOffset now, out ConduitLimitEventKind? eventKind, out ConduitLimitScope eventScope)
    {
        var route = request.Route;
        var source = _policy.SourceLimit(route);

        var keys = new List<((ConduitRouteClass Route, ConduitLimitScope Scope, string Key) Key, ConduitRateLimit Limit)>(3)
        {
            ((route, ConduitLimitScope.Global, string.Empty), _policy.GlobalLimit(route)),
        };
        if (request.ClientAddress is { Length: > 0 } address)
        {
            keys.Add(((route, ConduitLimitScope.Address, address), source));
        }

        if (request.Principal is { } principal)
        {
            keys.Add(((route, ConduitLimitScope.Principal, principal.Id), source));
        }

        var needed = keys.Count(k => !_buckets.ContainsKey(k.Key));
        if (needed > 0 && _buckets.Count + needed > _policy.MaxTrackedBuckets)
        {
            eventKind = ConduitLimitEventKind.StateTableFull;
            eventScope = ConduitLimitScope.Global;
            return ConduitAccessDecision.Denied(ConduitDenyReason.RateLimited, TimeSpan.FromSeconds(1));
        }

        var wait = TimeSpan.Zero;
        var deniedScope = ConduitLimitScope.Global;
        var buckets = new List<Bucket>(keys.Count);
        foreach (var (key, limit) in keys)
        {
            if (!_buckets.TryGetValue(key, out var bucket))
            {
                bucket = new Bucket(limit.Limit, now);
                _buckets[key] = bucket;
            }

            bucket.Refill(limit, now);
            buckets.Add(bucket);
            if (bucket.Tokens < 1)
            {
                var needWait = TimeSpan.FromSeconds((1 - bucket.Tokens) / limit.PerSecond);
                if (needWait > wait)
                {
                    wait = needWait;
                    deniedScope = key.Scope;
                }
            }
        }

        if (wait > TimeSpan.Zero)
        {
            eventKind = ConduitLimitEventKind.RateLimited;
            eventScope = deniedScope;
            return ConduitAccessDecision.Denied(ConduitDenyReason.RateLimited, wait);
        }

        foreach (var bucket in buckets)
        {
            bucket.Tokens -= 1;
        }

        eventKind = null;
        eventScope = ConduitLimitScope.Global;
        return ConduitAccessDecision.Allowed;
    }

    private void PruneIfDue(DateTimeOffset now)
    {
        if (now < _nextPrune)
        {
            return;
        }

        _nextPrune = now + TimeSpan.FromMinutes(1);
        var idle = new List<(ConduitRouteClass Route, ConduitLimitScope Scope, string Key)>();
        foreach (var (key, bucket) in _buckets)
        {
            var limit = key.Scope == ConduitLimitScope.Global ? _policy.GlobalLimit(key.Route) : _policy.SourceLimit(key.Route);
            bucket.Refill(limit, now);
            if (bucket.Tokens >= limit.Limit)
            {
                idle.Add(key);
            }
        }

        foreach (var key in idle)
        {
            _buckets.Remove(key);
        }
    }

    private void Count(ConduitLimitEventKind kind, ConduitRouteClass route, ConduitLimitScope scope)
    {
        if (_counter is null)
        {
            return;
        }

        try
        {
            _counter.Count(kind, route, scope);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            ConduitLimitLog.PortFailed(_logger, "counter", ex);
        }
    }

    private sealed class Bucket(double tokens, DateTimeOffset at)
    {
        private DateTimeOffset _at = at;

        public double Tokens { get; set; } = tokens;

        public void Refill(ConduitRateLimit limit, DateTimeOffset now)
        {
            if (now <= _at)
            {
                return;
            }

            var elapsed = (now - _at).TotalSeconds;
            _at = now;
            Tokens = Math.Min(limit.Limit, Tokens + (elapsed * limit.PerSecond));
        }
    }
}
