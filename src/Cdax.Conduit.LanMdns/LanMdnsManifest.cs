namespace Cdax.Conduit.LanMdns;

/// <summary>Component manifest of the LanMdns provider module. It depends only on the neutral Conduit core.</summary>
public static class LanMdnsManifest
{
    /// <summary>The manifest a host registers to make this provider available.</summary>
    public static ConduitComponentManifest Definition { get; } = ConduitComponentManifest.ForProvider("lan-mdns", enabledByDefault: true);
}
