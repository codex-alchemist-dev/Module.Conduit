namespace Cdax.Conduit.WireGuard;

/// <summary>Component manifest of the WireGuard provider module. It depends only on the neutral Conduit core.</summary>
public static class WireGuardManifest
{
    /// <summary>The manifest a host registers to make this provider available.</summary>
    public static ConduitComponentManifest Definition { get; } = ConduitComponentManifest.ForProvider("wireguard", enabledByDefault: false);
}
