namespace Cdax.Conduit.SshReverse;

/// <summary>Component manifest of the SshReverse provider module. It depends only on the neutral Conduit core.</summary>
public static class SshReverseManifest
{
    /// <summary>The manifest a host registers to make this provider available.</summary>
    public static ConduitComponentManifest Definition { get; } = ConduitComponentManifest.ForProvider("ssh-reverse", enabledByDefault: false);
}
