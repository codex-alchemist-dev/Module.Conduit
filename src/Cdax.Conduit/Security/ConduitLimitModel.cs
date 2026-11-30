namespace Cdax.Conduit.Security;

/// <summary>Route classes that carry their own rate-limit bucket (doc 49 section 5).</summary>
public enum ConduitRouteClass
{
    /// <summary>Sign-in and token exchange.</summary>
    SignIn,

    /// <summary>Read requests.</summary>
    Read,

    /// <summary>Write requests.</summary>
    Write,

    /// <summary>Webhook ingress from external sources. Has its own bucket so one noisy source cannot starve others.</summary>
    WebhookIngress,

    /// <summary>Long-lived streaming connections and subscriptions.</summary>
    Streaming,

    /// <summary>File uploads.</summary>
    FileUpload,
}

/// <summary>Kind of caller a limit applies to.</summary>
public enum ConduitPrincipalKind
{
    /// <summary>A person. Subject to human-style lockout.</summary>
    Human,

    /// <summary>An agent identity. Never locked by human-style counters.</summary>
    Agent,

    /// <summary>A module identity.</summary>
    Module,

    /// <summary>A device identity.</summary>
    Device,
}

/// <summary>A caller identity. <paramref name="IsOwner"/> marks the owner account, whose lockouts are always notified.</summary>
/// <param name="Id">Stable, non-empty identifier. Not a secret.</param>
/// <param name="Kind">Kind of caller.</param>
/// <param name="IsOwner">True for the owner account.</param>
public sealed record ConduitPrincipal(string Id, ConduitPrincipalKind Kind, bool IsOwner = false);

/// <summary>What a limit event concerned.</summary>
public enum ConduitLimitScope
{
    /// <summary>One principal.</summary>
    Principal,

    /// <summary>One client address.</summary>
    Address,

    /// <summary>Everything on one route class.</summary>
    Global,

    /// <summary>One account (lockout only).</summary>
    Account,
}

/// <summary>Kind of limit event counted through <see cref="IConduitLimitCounter"/>.</summary>
public enum ConduitLimitEventKind
{
    /// <summary>A request was refused by a token bucket.</summary>
    RateLimited,

    /// <summary>A request was refused because the subject is locked out.</summary>
    LockedOut,

    /// <summary>A lockout began.</summary>
    LockoutStarted,

    /// <summary>A lockout ended or was lifted.</summary>
    Unlocked,

    /// <summary>An agent identity failed to authenticate. Counted but never locked; doc 48 rules handle misuse.</summary>
    AgentAuthFailure,

    /// <summary>The state table was full, so the request was refused (fail closed).</summary>
    StateTableFull,
}

/// <summary>Counts every limit event so Kodo can alert on repeated hits (doc 49 section 5). Must not throw; a throw is logged and ignored.</summary>
public interface IConduitLimitCounter
{
    /// <summary>Counts one event. <paramref name="route"/> is null for lockout events.</summary>
    void Count(ConduitLimitEventKind kind, ConduitRouteClass? route, ConduitLimitScope scope);
}

/// <summary>Detail of a lockout or unlock, sent to the audit port.</summary>
/// <param name="Kind">Either <see cref="ConduitLimitEventKind.LockoutStarted"/> or <see cref="ConduitLimitEventKind.Unlocked"/>.</param>
/// <param name="Scope">Account or client address.</param>
/// <param name="Subject">The account id or client address.</param>
/// <param name="Principal">The account principal. Null when the lock is on an address only.</param>
/// <param name="Level">Repeat level of the lockout (1 is the first).</param>
/// <param name="Duration">Length of the lockout. Zero for an unlock.</param>
/// <param name="At">When it happened.</param>
/// <param name="Reason">Short machine-readable reason.</param>
public sealed record ConduitLockoutEvent(
    ConduitLimitEventKind Kind,
    ConduitLimitScope Scope,
    string Subject,
    ConduitPrincipal? Principal,
    int Level,
    TimeSpan Duration,
    DateTimeOffset At,
    string Reason);

/// <summary>Receives every lockout and unlock for the audit log (doc 48). Must not throw; a throw is logged and ignored.</summary>
public interface IConduitLockoutAudit
{
    /// <summary>Records a lockout or unlock.</summary>
    void Record(ConduitLockoutEvent lockoutEvent);
}

/// <summary>Tells the owner about a lockout on an owner account (doc 49 section 5). Must not throw; a throw is logged and ignored.</summary>
public interface IConduitOwnerNotifier
{
    /// <summary>Notifies the owner that an owner account was locked.</summary>
    void OwnerAccountLocked(ConduitLockoutEvent lockoutEvent);
}

/// <summary>One sign-in attempt for lockout accounting.</summary>
/// <param name="Account">The account being signed in to.</param>
/// <param name="ClientAddress">Client address, or null when unknown (then only the account counter applies).</param>
/// <param name="IsOwnerRecovery">True on the owner recovery path (doc 48). Recovery is never locked out.</param>
public sealed record ConduitSignInAttempt(ConduitPrincipal Account, string? ClientAddress, bool IsOwnerRecovery = false);

/// <summary>One request for rate limiting.</summary>
/// <param name="Route">Route class.</param>
/// <param name="Principal">Caller, or null before authentication.</param>
/// <param name="ClientAddress">Client address, or null when unknown.</param>
public sealed record ConduitRateRequest(ConduitRouteClass Route, ConduitPrincipal? Principal, string? ClientAddress);
