using System.Runtime.CompilerServices;

namespace Cdax.Conduit.Tests.PublicApi;

/// <summary>
/// Guards the public surface of Cdax.Conduit (the neutral core). A change to the surface fails here until the snapshot is
/// regenerated on purpose with <c>CDAX_CONDUIT_WRITE_API=1</c>, so a breaking change cannot slip into a consumer unnoticed.
/// </summary>
public sealed class PublicApiSurfaceTests
{
    private static readonly System.Reflection.Assembly _library = typeof(ConduitRegistry).Assembly;

    [Fact]
    public void Public_surface_matches_the_checked_in_snapshot() =>
        PublicApiSnapshot.Verify(_library, Path.Combine(Path.GetDirectoryName(ThisFile()) ?? ".", "PublicApi.txt"));

    [Fact]
    public void Every_exported_type_is_in_the_cdax_conduit_namespace() =>
        Assert.Empty(PublicApiSnapshot.OutsideNamespace(_library, "Cdax.Conduit"));

    [Fact]
    public void Public_surface_has_no_compiler_generated_members_leaking_out() =>
        Assert.DoesNotContain(PublicApiSnapshot.PublicSurface(_library), line => line.Contains('<'));

    private static string ThisFile([CallerFilePath] string path = "") => path;
}
