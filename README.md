# Module.Conduit

Remote-connectivity contracts and platform-neutral logic for a .NET host: LAN mDNS discovery, manual port forward,
cloudflared and SSH reverse offers, relay framing, STUN and ICE signaling, server key pinning, offer rules and an
access guard. The module reports which addresses a client may try. It does not run or configure tunnels itself.

## What is in this repo

- Contracts (`IConduitModule`, `IConduitProvider`, `ConduitOffer`, launcher and socket interfaces) and the logic
  written against them.
- Tests use in-memory fakes only. No network, process or clock beyond the injected fakes.

## What is not in this repo

Host providers stay with the host: the process launchers (cloudflared, SSH), the UDP and WebSocket transports, the
HTTP outside probe, the system address sources and the Tailscale CLI source. The host also supplies the
`IServiceCollection` wiring and the settings and setup bindings. Build the host side against this package.

## Build

```
dotnet build -c Release
dotnet test -c Release
dotnet format --verify-no-changes
```

Target: .NET 11. License: AGPL-3.0-only.
