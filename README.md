# Cdax.Conduit

Remote-connectivity contracts and platform-neutral logic for a .NET host: LAN mDNS discovery, manual port forward,
cloudflared and SSH reverse offers, relay framing, STUN and ICE signaling, server key pinning, offer rules and an
access guard. The module reports which addresses a client may try. It does not run or configure tunnels itself.

## Projects

| Project | Holds |
|---|---|
| `Cdax.Conduit` | The neutral core: contracts (`IConduitModule`, `IConduitProvider`, `ConduitOffer`), the registry, offer rules, readiness, the access guard, server key pinning, the manual port forward and relay modules, the overlay address contract, and `ConduitComponentManifest`. No provider code. |
| `Cdax.Conduit.Cloudflared` | Cloudflare Tunnel module over a host-supplied launcher. |
| `Cdax.Conduit.Tailscale` | Tailscale overlay module over a host-supplied address source. |
| `Cdax.Conduit.WireGuard` | WireGuard overlay module. |
| `Cdax.Conduit.SshReverse` | SSH reverse tunnel module over a host-supplied process launcher. |
| `Cdax.Conduit.P2p` | STUN gathering, ICE signaling and the P2P module. |
| `Cdax.Conduit.LanMdns` | LAN mDNS discovery. Needs `LanMdnsOptions` (service type and instance name) from the host. |

A provider references only `Cdax.Conduit`, never another provider. Each provider exposes a `<Provider>Manifest.Definition`
(`ConduitComponentManifest`: id, version, `DependsOn` the core, provided contract, default state) that the host maps onto
its own module system. When a provider gets its own repository it is named `Conduit.Module.<Provider>`.

Tests use in-memory fakes only. No network, process or clock beyond the injected fakes. Each project has a public API
snapshot (`tests/<Project>.Tests/PublicApi/PublicApi.txt`). A change to a public surface fails its snapshot test until it
is regenerated on purpose with `CDAX_CONDUIT_WRITE_API=1`.

## What is not in this repo

Host providers stay with the host: the process launchers (cloudflared, SSH), the UDP and WebSocket transports, the
HTTP outside probe, the system address sources and the Tailscale CLI source. The host also supplies the
`IServiceCollection` wiring and the settings and setup bindings. Build the host side against these packages.

## Usage

Core types live in the `Cdax.Conduit` namespace (the access guard is in `Cdax.Conduit.Security`). Each provider has its own namespace segment, for example `Cdax.Conduit.Cloudflared` or `Cdax.Conduit.LanMdns`.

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

### Advertise over mDNS

The mDNS module names no product. The host supplies the DNS-SD service type and the instance name; construction throws
`ArgumentException` (naming `ServiceType` or `InstanceName`) when either is missing or malformed.

```csharp
using Cdax.Conduit.LanMdns;

var options = new LanMdnsOptions(
    ServiceType: "_conduit-sample._tcp.local",   // _name._tcp.local or _name._udp.local
    InstanceName: "sample-host");
var module = new LanMdnsModule(options, addressSource, responderFactory);
```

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
