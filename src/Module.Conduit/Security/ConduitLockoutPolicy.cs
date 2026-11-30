namespace Cdax.Conduit.Security;

/// <summary>
/// Authentication lockout policy (doc 49 section 5): <see cref="Threshold"/> failures inside <see cref="Window"/> start a
/// lock of <see cref="BaseLockout"/>, doubling per repeat up to <see cref="Cap"/>. Floors: the threshold may not exceed
/// <see cref="ConduitAccessFloor.MaxFailureThreshold"/>, the backoff must exist (a positive base), and the cap may not
/// exceed <see cref="ConduitAccessFloor.MaxLockoutCap"/>.
/// </summary>
public sealed record ConduitLockoutPolicy
{
    /// <summary>Failures inside <see cref="Window"/> that start a lockout.</summary>
    public int Threshold { get; init; } = 5;

    /// <summary>Window in which failures are counted.</summary>
    public TimeSpan Window { get; init; } = TimeSpan.FromMinutes(15);

    /// <summary>Length of the first lockout. Each repeat doubles it.</summary>
    public TimeSpan BaseLockout { get; init; } = TimeSpan.FromMinutes(15);

    /// <summary>Longest lockout the doubling may reach.</summary>
    public TimeSpan Cap { get; init; } = TimeSpan.FromHours(24);

    /// <summary>Most account and address entries held at once. When full after pruning, new sign-ins are refused (fail closed).</summary>
    public int MaxTrackedSubjects { get; init; } = 100_000;

    /// <summary>The shipped defaults.</summary>
    public static ConduitLockoutPolicy Shipped { get; } = new();

    /// <summary>Returns why the policy is invalid on its own. Empty means valid.</summary>
    public IReadOnlyList<string> Validate()
    {
        var problems = new List<string>();
        if (Threshold <= 0)
        {
            problems.Add("Threshold must be positive.");
        }

        if (Window <= TimeSpan.Zero)
        {
            problems.Add("Window must be positive.");
        }

        if (BaseLockout <= TimeSpan.Zero)
        {
            problems.Add("BaseLockout must be positive; the backoff must exist.");
        }

        if (Cap <= TimeSpan.Zero)
        {
            problems.Add("Cap must be positive.");
        }

        if (BaseLockout > Cap)
        {
            problems.Add("BaseLockout must not exceed Cap.");
        }

        if (MaxTrackedSubjects <= 0)
        {
            problems.Add("MaxTrackedSubjects must be positive.");
        }

        return problems;
    }

    /// <summary>Returns why the policy is looser than the floor. Empty means within the floor.</summary>
    public IReadOnlyList<string> ValidateAgainstFloor()
    {
        var problems = new List<string>();
        if (Threshold > ConduitAccessFloor.MaxFailureThreshold)
        {
            problems.Add($"Threshold may not exceed {ConduitAccessFloor.MaxFailureThreshold}.");
        }

        if (Cap > ConduitAccessFloor.MaxLockoutCap)
        {
            problems.Add($"Cap may not exceed {ConduitAccessFloor.MaxLockoutCap}.");
        }

        return problems;
    }

    /// <summary>
    /// Returns a copy with every value past the floor pulled back to it: the threshold to the ceiling, the cap to 24 hours.
    /// A missing backoff (non-positive base, window or cap) is replaced by the shipped value, and a base above the cap is lowered to it.
    /// </summary>
    public ConduitLockoutPolicy Clamped()
    {
        var threshold = Threshold <= 0 ? Shipped.Threshold : Math.Min(Threshold, ConduitAccessFloor.MaxFailureThreshold);
        var window = Window <= TimeSpan.Zero ? Shipped.Window : Window;
        var cap = Cap <= TimeSpan.Zero ? Shipped.Cap : (Cap > ConduitAccessFloor.MaxLockoutCap ? ConduitAccessFloor.MaxLockoutCap : Cap);
        var baseLockout = BaseLockout <= TimeSpan.Zero ? Shipped.BaseLockout : BaseLockout;
        if (baseLockout > cap)
        {
            baseLockout = cap;
        }

        return this with
        {
            Threshold = threshold,
            Window = window,
            BaseLockout = baseLockout,
            Cap = cap,
            MaxTrackedSubjects = MaxTrackedSubjects > 0 ? MaxTrackedSubjects : Shipped.MaxTrackedSubjects,
        };
    }
}
