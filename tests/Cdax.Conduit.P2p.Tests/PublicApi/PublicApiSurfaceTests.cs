using System.Runtime.CompilerServices;
using Cdax.Conduit.Tests.PublicApi;

namespace Cdax.Conduit.P2p.Tests.PublicApi;

/// <summary>Guards the public surface of Cdax.Conduit.P2p. Regenerate the snapshot on purpose with <c>CDAX_CONDUIT_WRITE_API=1</c>.</summary>
public sealed class PublicApiSurfaceTests
{
    private static readonly System.Reflection.Assembly _library = typeof(P2pIceModule).Assembly;

    [Fact]
    public void Public_surface_matches_the_checked_in_snapshot() =>
        PublicApiSnapshot.Verify(_library, Path.Combine(Path.GetDirectoryName(ThisFile()) ?? ".", "PublicApi.txt"));

    [Fact]
    public void Every_exported_type_is_in_the_provider_namespace() =>
        Assert.Empty(PublicApiSnapshot.OutsideNamespace(_library, "Cdax.Conduit.P2p"));

    [Fact]
    public void The_manifest_depends_only_on_the_neutral_core() =>
        Assert.Equal([ConduitComponentManifest.CoreId], P2pManifest.Definition.DependsOn);

    private static string ThisFile([CallerFilePath] string path = "") => path;
}
