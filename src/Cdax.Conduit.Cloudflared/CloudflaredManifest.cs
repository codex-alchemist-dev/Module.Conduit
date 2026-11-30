namespace Cdax.Conduit.Cloudflared;

/// <summary>Component manifest of the Cloudflared provider module. It depends only on the neutral Conduit core.</summary>
public static class CloudflaredManifest
{
    /// <summary>The manifest a host registers to make this provider available.</summary>
    public static ConduitComponentManifest Definition { get; } = ConduitComponentManifest.ForProvider("cloudflared", enabledByDefault: false);
}
