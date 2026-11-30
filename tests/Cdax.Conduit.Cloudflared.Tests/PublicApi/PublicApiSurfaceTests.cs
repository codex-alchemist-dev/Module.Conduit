using System.Runtime.CompilerServices;
using Cdax.Conduit.Tests.PublicApi;

namespace Cdax.Conduit.Cloudflared.Tests.PublicApi;

/// <summary>Guards the public surface of Cdax.Conduit.Cloudflared. Regenerate the snapshot on purpose with <c>CDAX_CONDUIT_WRITE_API=1</c>.</summary>
public sealed class PublicApiSurfaceTests
{
    private static readonly System.Reflection.Assembly _library = typeof(CloudflaredModule).Assembly;

    [Fact]
    public void Public_surface_matches_the_checked_in_snapshot() =>
        PublicApiSnapshot.Verify(_library, Path.Combine(Path.GetDirectoryName(ThisFile()) ?? ".", "PublicApi.txt"));

    [Fact]
    public void Every_exported_type_is_in_the_provider_namespace() =>
        Assert.Empty(PublicApiSnapshot.OutsideNamespace(_library, "Cdax.Conduit.Cloudflared"));

    [Fact]
    public void The_manifest_depends_only_on_the_neutral_core() =>
        Assert.Equal([ConduitComponentManifest.CoreId], CloudflaredManifest.Definition.DependsOn);

    private static string ThisFile([CallerFilePath] string path = "") => path;
}
