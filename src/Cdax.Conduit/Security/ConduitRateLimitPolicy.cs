namespace Cdax.Conduit.Security;

/// <summary>A token-bucket limit: <see cref="Limit"/> requests per <see cref="Window"/>, with a burst of <see cref="Limit"/>.</summary>
/// <param name="Limit">Bucket capacity and requests allowed per window.</param>
/// <param name="Window">Time over which a full bucket refills.</param>
public readonly record struct ConduitRateLimit(int Limit, TimeSpan Window)
{
    /// <summary>Refill rate in tokens per second. Zero when the limit is not valid.</summary>
    public double PerSecond => Limit > 0 && Window > TimeSpan.Zero ? Limit / Window.TotalSeconds : 0;
}

/// <summary>Highest per-source request rate (requests per second) each route class may be configured for. Doc 49 section 5 floor.</summary>
public static class ConduitRateFloor
{
    /// <summary>The global bucket of a route may be at most this many times its per-source limit.</summary>
    public const int GlobalMultiplier = 50;

    /// <summary>Per-source ceiling in requests per second for a route class. Operators may go lower, never higher.</summary>
    public static double MaxPerSecond(ConduitRouteClass route) => route switch
    {
        ConduitRouteClass.SignIn => 1,
        ConduitRouteClass.Read => 20,
        ConduitRouteClass.Write => 10,
        ConduitRouteClass.WebhookIngress => 50,
        ConduitRouteClass.Streaming => 5,
        ConduitRouteClass.FileUpload => 2,
        _ => throw new ArgumentOutOfRangeException(nameof(route)),
    };
}

/// <summary>
/// Token-bucket policy for every route class. The per-source limit applies to each principal and each client address
/// separately; the global limit (<see cref="GlobalMultiplier"/> times the per-source limit) applies to the whole route
/// class, so one noisy source cannot starve the rest. Defaults are PLANNED, operator-tightenable values; the ceilings in
/// <see cref="ConduitRateFloor"/> are not settings.
/// </summary>
public sealed record ConduitRateLimitPolicy
{
    /// <summary>Per-source limit per route class. A missing route uses <see cref="DefaultLimit"/>.</summary>
    public IReadOnlyDictionary<ConduitRouteClass, ConduitRateLimit> PerSource { get; init; } = new Dictionary<ConduitRouteClass, ConduitRateLimit>();

    /// <summary>Global limit per route class is the per-source limit times this.</summary>
    public int GlobalMultiplier { get; init; } = 10;

    /// <summary>Most buckets held at once. When full after pruning, new sources are refused (fail closed).</summary>
    public int MaxTrackedBuckets { get; init; } = 100_000;

    /// <summary>The shipped defaults.</summary>
    public static ConduitRateLimitPolicy Shipped { get; } = new();

    /// <summary>The default per-source limit of a route class.</summary>
    public static ConduitRateLimit DefaultLimit(ConduitRouteClass route) => route switch
    {
        ConduitRouteClass.SignIn => new(10, TimeSpan.FromMinutes(1)),
        ConduitRouteClass.Read => new(20, TimeSpan.FromSeconds(1)),
        ConduitRouteClass.Write => new(10, TimeSpan.FromSeconds(1)),
        ConduitRouteClass.WebhookIngress => new(30, TimeSpan.FromSeconds(1)),
        ConduitRouteClass.Streaming => new(2, TimeSpan.FromSeconds(1)),
        ConduitRouteClass.FileUpload => new(1, TimeSpan.FromSeconds(1)),
        _ => throw new ArgumentOutOfRangeException(nameof(route)),
    };

    /// <summary>The per-source limit for a route, or the default when the route is not set.</summary>
    public ConduitRateLimit SourceLimit(ConduitRouteClass route) =>
        PerSource.TryGetValue(route, out var limit) ? limit : DefaultLimit(route);

    /// <summary>The global limit for a route.</summary>
    public ConduitRateLimit GlobalLimit(ConduitRouteClass route)
    {
        var source = SourceLimit(route);
        return new ConduitRateLimit(checked(source.Limit * GlobalMultiplier), source.Window);
    }

    /// <summary>Returns a copy with one route's per-source limit replaced.</summary>
    public ConduitRateLimitPolicy With(ConduitRouteClass route, ConduitRateLimit limit)
    {
        var copy = new Dictionary<ConduitRouteClass, ConduitRateLimit>(PerSource) { [route] = limit };
        return this with { PerSource = copy };
    }

    /// <summary>Returns why the policy is invalid on its own: a non-positive limit, window, multiplier or table size. Empty means valid.</summary>
    public IReadOnlyList<string> Validate()
    {
        var problems = new List<string>();
        foreach (var route in Enum.GetValues<ConduitRouteClass>())
        {
            var limit = SourceLimit(route);
            if (limit.Limit <= 0 || limit.Window <= TimeSpan.Zero)
            {
                problems.Add($"Rate limit for {route} must have a positive limit and window.");
            }
        }

        if (GlobalMultiplier <= 0)
        {
            problems.Add("GlobalMultiplier must be positive.");
        }

        if (MaxTrackedBuckets <= 0)
        {
            problems.Add("MaxTrackedBuckets must be positive.");
        }

        return problems;
    }

    /// <summary>Returns why the policy is looser than the floor: a per-source rate above the route ceiling, or a global multiplier above the floor. Empty means within the floor.</summary>
    public IReadOnlyList<string> ValidateAgainstFloor()
    {
        var problems = new List<string>();
        foreach (var route in Enum.GetValues<ConduitRouteClass>())
        {
            var limit = SourceLimit(route);
            if (limit.PerSecond > ConduitRateFloor.MaxPerSecond(route))
            {
                problems.Add($"Rate for {route} may not exceed {ConduitRateFloor.MaxPerSecond(route)} per second.");
            }
        }

        if (GlobalMultiplier > ConduitRateFloor.GlobalMultiplier)
        {
            problems.Add($"GlobalMultiplier may not exceed {ConduitRateFloor.GlobalMultiplier}.");
        }

        return problems;
    }

    /// <summary>Returns a copy with every value past the floor pulled back to the ceiling. Invalid values are replaced by the default.</summary>
    public ConduitRateLimitPolicy Clamped()
    {
        var limits = new Dictionary<ConduitRouteClass, ConduitRateLimit>();
        foreach (var route in Enum.GetValues<ConduitRouteClass>())
        {
            var limit = SourceLimit(route);
            if (limit.Limit <= 0 || limit.Window <= TimeSpan.Zero)
            {
                limit = DefaultLimit(route);
            }

            var ceiling = ConduitRateFloor.MaxPerSecond(route);
            if (limit.PerSecond > ceiling)
            {
                // Keep the window and lower the count; if that rounds to a rate still over the ceiling, stretch the window.
                limit = new ConduitRateLimit(Math.Max(1, (int)Math.Floor(ceiling * limit.Window.TotalSeconds)), limit.Window);
                if (limit.PerSecond > ceiling)
                {
                    limit = new ConduitRateLimit(1, TimeSpan.FromSeconds(Math.Ceiling(1 / ceiling)));
                }
            }

            limits[route] = limit;
        }

        return this with
        {
            PerSource = limits,
            GlobalMultiplier = Math.Clamp(GlobalMultiplier, 1, ConduitRateFloor.GlobalMultiplier),
            MaxTrackedBuckets = MaxTrackedBuckets > 0 ? MaxTrackedBuckets : Shipped.MaxTrackedBuckets,
        };
    }
}
