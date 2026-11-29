# Module.Conduit

Remote-connectivity contracts and platform-neutral logic for a .NET host: LAN mDNS discovery, manual port forward,
cloudflared and SSH reverse offers, relay framing, STUN and ICE signaling, server key pinning, offer rules and an
access guard. The module reports which addresses a client may try. It does not run or configure tunnels itself.

## What is in this repo

- Contracts (`IConduitModule`, `IConduitProvider`, `ConduitOffer`, launcher and socket interfaces) and the logic
  written against them.
- Tests use in-memory fakes only. No network, process or clock beyond the injected fakes.
- A public API snapshot (`tests/Module.Conduit.Tests/PublicApi/PublicApi.txt`). A change to the public surface fails
  the snapshot test until it is regenerated on purpose with `MODULE_CONDUIT_WRITE_API=1`.

## What is not in this repo

Host providers stay with the host: the process launchers (cloudflared, SSH), the UDP and WebSocket transports, the
HTTP outside probe, the system address sources and the Tailscale CLI source. The host also supplies the
`IServiceCollection` wiring and the settings and setup bindings. Build the host side against this package.

## Usage

All public types live in the `Cdax.Conduit` namespace (the access guard is in `Cdax.Conduit.Security`).

### Start the modules

The host creates a `ConduitRegistry` from its module instances, then starts it with a `ConduitContext`. The registry
rejects two modules with the same `Id`.

```csharp
using Cdax.Conduit;
using Microsoft.Extensions.Logging;

await using var registry = new ConduitRegistry(hostModules, logger);

var context = new ConduitContext(
    LocalPort: 7443,
    ServerKeyHash: serverKeyHash,   // the pinned server key hash the host supplies
    Settings: conduitSettings,      // your IConduitSettings implementation (see below)
    Time: TimeProvider.System,
    Logger: logger);

IReadOnlyList<ModuleStatus> statuses = await registry.StartAsync(context, cancellationToken);

IReadOnlyList<ConduitOffer> offers = registry.CurrentOffers();
```

`CurrentOffers()` returns the addresses a client may try, each with its `Scope`, `Uri`, `ServerKeyHash`, expiry and
whether it `RequiresRelay`. The module never opens a tunnel itself. A host module that does (for example a cloudflared
launcher) reports its state through `IConduitModule.Status` and the `StatusChanged` event.

### Read settings

`IConduitSettings` is the only way the module reads configuration. The host decides where values come from.

```csharp
using Cdax.Conduit;

public sealed class DictionarySettings(IReadOnlyDictionary<string, object> values) : IConduitSettings
{
    public T Read<T>(string key, T defaultValue) =>
        values.TryGetValue(key, out var value) && value is T typed ? typed : defaultValue;
}
```

### Guard incoming requests

`ConduitAccessGuard` rate-limits requests per listener and client, and backs off after repeated failed
authentication. Check every request before doing work, and report each authentication result back.

```csharp
using Cdax.Conduit.Security;

var guard = new ConduitAccessGuard(ConduitAccessOptions.Shipped, TimeProvider.System);

ConduitAccessDecision admit = guard.TryAdmitRequest(listenerId, clientKey);
if (admit.Verdict == ConduitAccessVerdict.Denied)
{
    // Reject the request. admit.RetryAfter says how long the client should wait.
    return;
}

ConduitAccessDecision after = guard.RecordAuthResult(listenerId, clientKey, success: passwordOk);
```

`ConduitAccessOptions.Shipped` allows 20 requests per 1-second window and 5 failures before a lockout. Call
`Validate()` on custom options for basic problems (zero or negative values). Call `ValidateAgainstFloor()` to check
them against `ConduitAccessFloor`, the limits a host cannot loosen past.

## Build

```
dotnet build -c Release
dotnet test -c Release
dotnet format --verify-no-changes
```

Targets: .NET 10 (LTS) and .NET 11 (stable). .NET 12 (preview) builds are advisory and run only when the preview SDK
is installed. License: AGPL-3.0-only.
