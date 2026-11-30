using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Cdax.Conduit.Security;

/// <summary>
/// Failed sign-in lockout (doc 49 section 5). Failures are counted per account and per client address. Reaching the
/// threshold inside the window locks that account or address for the base period, doubling on each repeat up to the cap.
/// Rules: a success clears the account's counter and backoff level but not the address counter (one valid login cannot
/// wash a password-spraying address); agent identities are never locked (their failures are only counted); the owner
/// recovery path is never locked out, and a successful recovery lifts an owner lock, so the owner cannot be locked out
/// permanently. Every lock and unlock goes to the audit port, an owner-account lock goes to the owner-notification port,
/// and all events go to the counter port. Fails closed on an internal fault.
/// </summary>
public sealed class ConduitAuthLockout
{
    private const int _maxLevel = 32;

    private readonly ConduitLockoutPolicy _policy;
    private readonly TimeProvider _time;
    private readonly IConduitLimitCounter? _counter;
    private readonly IConduitLockoutAudit? _audit;
    private readonly IConduitOwnerNotifier? _notifier;
    private readonly ILogger _logger;
    private readonly Dictionary<(ConduitLimitScope Scope, string Key), Subject> _subjects = new();
    private readonly Lock _gate = new();
    private DateTimeOffset _nextPrune;

    /// <summary>Creates the tracker. A policy that is invalid or looser than the floor is rejected.</summary>
    public ConduitAuthLockout(
        ConduitLockoutPolicy policy,
        TimeProvider? timeProvider = null,
        IConduitLockoutAudit? audit = null,
        IConduitOwnerNotifier? ownerNotifier = null,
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
        _audit = audit;
        _notifier = ownerNotifier;
        _counter = counter;
        _logger = logger ?? NullLogger.Instance;
        _nextPrune = _time.GetUtcNow() + policy.Window;
    }

    /// <summary>The policy this tracker enforces.</summary>
    public ConduitLockoutPolicy Policy => _policy;

    /// <summary>Number of account and address entries held in memory. Diagnostic.</summary>
    public int TrackedSubjectCount
    {
        get
        {
            lock (_gate)
            {
                return _subjects.Count;
            }
        }
    }

    /// <summary>Checks whether a sign-in may be attempted now. Denied with the time left when the account or the address is locked.</summary>
    public ConduitAccessDecision CheckSignIn(ConduitSignInAttempt attempt)
    {
        Validate(attempt);
        if (IsExempt(attempt))
        {
            return ConduitAccessDecision.Allowed;
        }

        return Run(attempt, static (self, a, now, events) => self.CheckCore(a, now, events));
    }

    /// <summary>
    /// Records the result of a sign-in attempt. Returns Denied when the account or address is locked after this result,
    /// with the time left. While a lock is active, results are refused and do not change its length.
    /// </summary>
    public ConduitAccessDecision RecordResult(ConduitSignInAttempt attempt, bool success)
    {
        Validate(attempt);

        if (attempt.Account.Kind != ConduitPrincipalKind.Human)
        {
            if (!success)
            {
                Count(ConduitLimitEventKind.AgentAuthFailure, ConduitLimitScope.Account);
            }

            return ConduitAccessDecision.Allowed;
        }

        if (attempt.IsOwnerRecovery)
        {
            return success ? Run(attempt, static (self, a, now, events) => self.RecoverCore(a, now, events)) : ConduitAccessDecision.Allowed;
        }

        return Run(attempt, (self, a, now, events) => self.RecordCore(a, success, now, events));
    }

    /// <summary>Lifts the lock and backoff on an account, for example after the owner approves an unlock. Returns true when a lock was lifted.</summary>
    public bool Unlock(string accountId, string reason)
    {
        ArgumentException.ThrowIfNullOrEmpty(accountId);
        ArgumentException.ThrowIfNullOrEmpty(reason);

        var events = new List<ConduitLockoutEvent>();
        bool lifted;
        try
        {
            lock (_gate)
            {
                var now = _time.GetUtcNow();
                lifted = false;
                if (_subjects.TryGetValue((ConduitLimitScope.Account, accountId), out var subject))
                {
                    TrimSubject(subject, ConduitLimitScope.Account, accountId, now, events);
                    if (subject.LockedUntil is not null)
                    {
                        lifted = true;
                        events.Add(UnlockEvent(ConduitLimitScope.Account, accountId, subject.Principal, subject.Level, now, reason));
                    }

                    _subjects.Remove((ConduitLimitScope.Account, accountId));
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            ConduitLimitLog.LockoutFailed(_logger, ex);
            return false;
        }

        Emit(events);
        return lifted;
    }

    private ConduitAccessDecision Run(ConduitSignInAttempt attempt, Func<ConduitAuthLockout, ConduitSignInAttempt, DateTimeOffset, List<ConduitLockoutEvent>, ConduitAccessDecision> core)
    {
        var events = new List<ConduitLockoutEvent>();
        ConduitAccessDecision decision;
        try
        {
            lock (_gate)
            {
                var now = _time.GetUtcNow();
                PruneIfDue(now, events);
                decision = core(this, attempt, now, events);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            ConduitLimitLog.LockoutFailed(_logger, ex);
            return ConduitAccessDecision.Denied(ConduitDenyReason.LockedOut, TimeSpan.FromSeconds(1));
        }

        Emit(events);
        if (!decision.IsAllowed && events.Count == 0)
        {
            Count(ConduitLimitEventKind.LockedOut, ConduitLimitScope.Account);
        }

        return decision;
    }

    private static bool IsExempt(ConduitSignInAttempt attempt) =>
        attempt.Account.Kind != ConduitPrincipalKind.Human || attempt.IsOwnerRecovery;

    private static void Validate(ConduitSignInAttempt attempt)
    {
        ArgumentNullException.ThrowIfNull(attempt);
        ArgumentNullException.ThrowIfNull(attempt.Account);
        ArgumentException.ThrowIfNullOrEmpty(attempt.Account.Id);
    }

    private ConduitAccessDecision CheckCore(ConduitSignInAttempt attempt, DateTimeOffset now, List<ConduitLockoutEvent> events)
    {
        var wait = TimeSpan.Zero;
        foreach (var (scope, key) in Keys(attempt))
        {
            if (_subjects.TryGetValue((scope, key), out var subject))
            {
                TrimSubject(subject, scope, key, now, events);
                if (subject.LockedUntil is { } until && until - now > wait)
                {
                    wait = until - now;
                }
            }
        }

        return wait > TimeSpan.Zero ? ConduitAccessDecision.Denied(ConduitDenyReason.LockedOut, wait) : ConduitAccessDecision.Allowed;
    }

    private ConduitAccessDecision RecoverCore(ConduitSignInAttempt attempt, DateTimeOffset now, List<ConduitLockoutEvent> events)
    {
        var key = (ConduitLimitScope.Account, attempt.Account.Id);
        if (_subjects.TryGetValue(key, out var subject))
        {
            TrimSubject(subject, key.Item1, key.Item2, now, events);
            if (subject.LockedUntil is not null)
            {
                events.Add(UnlockEvent(key.Item1, key.Item2, attempt.Account, subject.Level, now, "owner-recovery"));
            }

            _subjects.Remove(key);
        }

        return ConduitAccessDecision.Allowed;
    }

    private ConduitAccessDecision RecordCore(ConduitSignInAttempt attempt, bool success, DateTimeOffset now, List<ConduitLockoutEvent> events)
    {
        var keys = Keys(attempt);
        var wait = TimeSpan.Zero;
        foreach (var (scope, key) in keys)
        {
            if (_subjects.TryGetValue((scope, key), out var existing))
            {
                TrimSubject(existing, scope, key, now, events);
                if (existing.LockedUntil is { } until && until - now > wait)
                {
                    wait = until - now;
                }
            }
        }

        if (wait > TimeSpan.Zero)
        {
            return ConduitAccessDecision.Denied(ConduitDenyReason.LockedOut, wait);
        }

        if (success)
        {
            _subjects.Remove((ConduitLimitScope.Account, attempt.Account.Id));
            return ConduitAccessDecision.Allowed;
        }

        var needed = keys.Count(k => !_subjects.ContainsKey(k));
        if (needed > 0 && _subjects.Count + needed > _policy.MaxTrackedSubjects)
        {
            events.Add(new ConduitLockoutEvent(ConduitLimitEventKind.StateTableFull, ConduitLimitScope.Account, string.Empty, null, 0, TimeSpan.Zero, now, "state-table-full"));
            return ConduitAccessDecision.Denied(ConduitDenyReason.LockedOut, TimeSpan.FromSeconds(1));
        }

        foreach (var (scope, key) in keys)
        {
            if (!_subjects.TryGetValue((scope, key), out var subject))
            {
                subject = new Subject(now) { Principal = scope == ConduitLimitScope.Account ? attempt.Account : null };
                _subjects[(scope, key)] = subject;
            }

            subject.Failures.Enqueue(now);
            subject.QuietSince = now;
            if (subject.Failures.Count < _policy.Threshold)
            {
                continue;
            }

            subject.Failures.Clear();
            subject.Level = Math.Min(subject.Level + 1, _maxLevel);
            var duration = LockoutFor(subject.Level);
            subject.LockedUntil = now + duration;
            if (duration > wait)
            {
                wait = duration;
            }

            events.Add(new ConduitLockoutEvent(ConduitLimitEventKind.LockoutStarted, scope, key, subject.Principal, subject.Level, duration, now, "failed-sign-ins"));
        }

        return wait > TimeSpan.Zero ? ConduitAccessDecision.Denied(ConduitDenyReason.LockedOut, wait) : ConduitAccessDecision.Allowed;
    }

    private static List<(ConduitLimitScope Scope, string Key)> Keys(ConduitSignInAttempt attempt)
    {
        var keys = new List<(ConduitLimitScope, string)>(2) { (ConduitLimitScope.Account, attempt.Account.Id) };
        if (attempt.ClientAddress is { Length: > 0 } address)
        {
            keys.Add((ConduitLimitScope.Address, address));
        }

        return keys;
    }

    private TimeSpan LockoutFor(int level)
    {
        var duration = _policy.BaseLockout;
        for (var i = 1; i < level && duration < _policy.Cap; i++)
        {
            duration += duration;
        }

        return duration < _policy.Cap ? duration : _policy.Cap;
    }

    /// <summary>Drops expired failures, ends an expired lock (emitting an unlock event), and forgets the level after a quiet cap.</summary>
    private void TrimSubject(Subject subject, ConduitLimitScope scope, string key, DateTimeOffset now, List<ConduitLockoutEvent> events)
    {
        if (subject.LockedUntil is { } until && until <= now)
        {
            events.Add(UnlockEvent(scope, key, subject.Principal, subject.Level, now, "expired"));
            subject.QuietSince = until;
            subject.LockedUntil = null;
        }

        if (subject.Level > 0 && subject.LockedUntil is null && now - subject.QuietSince >= _policy.Cap)
        {
            subject.Level = 0;
        }

        var cutoff = now - _policy.Window;
        while (subject.Failures.Count > 0 && subject.Failures.Peek() <= cutoff)
        {
            subject.Failures.Dequeue();
        }
    }

    private static ConduitLockoutEvent UnlockEvent(ConduitLimitScope scope, string key, ConduitPrincipal? principal, int level, DateTimeOffset now, string reason) =>
        new(ConduitLimitEventKind.Unlocked, scope, key, principal, level, TimeSpan.Zero, now, reason);

    private void PruneIfDue(DateTimeOffset now, List<ConduitLockoutEvent> events)
    {
        if (now < _nextPrune)
        {
            return;
        }

        _nextPrune = now + _policy.Window;
        var idle = new List<(ConduitLimitScope, string)>();
        foreach (var (key, subject) in _subjects)
        {
            TrimSubject(subject, key.Scope, key.Key, now, events);
            if (subject.Failures.Count == 0 && subject.LockedUntil is null && subject.Level == 0)
            {
                idle.Add(key);
            }
        }

        foreach (var key in idle)
        {
            _subjects.Remove(key);
        }
    }

    private void Emit(List<ConduitLockoutEvent> events)
    {
        foreach (var lockoutEvent in events)
        {
            Count(lockoutEvent.Kind, lockoutEvent.Scope);
            if (lockoutEvent.Kind is ConduitLimitEventKind.StateTableFull)
            {
                continue;
            }

            Call("audit", () => _audit?.Record(lockoutEvent));
            if (lockoutEvent is { Kind: ConduitLimitEventKind.LockoutStarted, Scope: ConduitLimitScope.Account, Principal.IsOwner: true })
            {
                Call("owner-notifier", () => _notifier?.OwnerAccountLocked(lockoutEvent));
            }
        }
    }

    private void Count(ConduitLimitEventKind kind, ConduitLimitScope scope) => Call("counter", () => _counter?.Count(kind, null, scope));

    private void Call(string port, Action action)
    {
        try
        {
            action();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            ConduitLimitLog.PortFailed(_logger, port, ex);
        }
    }

    private sealed class Subject(DateTimeOffset createdAt)
    {
        public Queue<DateTimeOffset> Failures { get; } = new();

        public int Level { get; set; }

        public DateTimeOffset? LockedUntil { get; set; }

        public DateTimeOffset QuietSince { get; set; } = createdAt;

        public ConduitPrincipal? Principal { get; set; }
    }
}
