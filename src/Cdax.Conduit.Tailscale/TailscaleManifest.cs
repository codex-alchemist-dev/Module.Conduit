namespace Cdax.Conduit.Tailscale;

/// <summary>Component manifest of the Tailscale provider module. It depends only on the neutral Conduit core.</summary>
public static class TailscaleManifest
{
    /// <summary>The manifest a host registers to make this provider available.</summary>
    public static ConduitComponentManifest Definition { get; } = ConduitComponentManifest.ForProvider("tailscale", enabledByDefault: false);
}
