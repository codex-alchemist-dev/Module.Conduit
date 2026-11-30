namespace Cdax.Conduit.P2p;

/// <summary>Component manifest of the P2p provider module. It depends only on the neutral Conduit core.</summary>
public static class P2pManifest
{
    /// <summary>The manifest a host registers to make this provider available.</summary>
    public static ConduitComponentManifest Definition { get; } = ConduitComponentManifest.ForProvider("p2p", enabledByDefault: false);
}
