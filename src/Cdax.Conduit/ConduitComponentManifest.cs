namespace Cdax.Conduit;

/// <summary>
/// Declares one Conduit component (the neutral core or one provider) so a host can register it with its own module system.
/// The shape mirrors the generic component manifest of the shared kernel (id, version, edges, provided contracts), without
/// referencing it, so this library keeps no dependency. A host maps the record onto its own manifest type.
/// </summary>
/// <param name="Id">Lowercase kebab-case, unique per install, stable across versions.</param>
/// <param name="Version">SemVer of the component.</param>
/// <param name="DependsOn">Component ids this one needs. Each must be present and enabled.</param>
/// <param name="Provides">Contract names this component implements, for example <c>conduit:provider:cloudflared</c>.</param>
/// <param name="EnabledByDefault">The state when the operator set nothing. Providers that expose a host are off by default.</param>
/// <param name="Family">Optional grouping label with no behaviour. Every Conduit component uses <c>conduit</c>.</param>
public sealed record ConduitComponentManifest(
    string Id,
    string Version,
    IReadOnlyList<string> DependsOn,
    IReadOnlyList<string> Provides,
    bool EnabledByDefault = false,
    string? Family = ConduitComponentManifest.ConduitFamily)
{
    /// <summary>Family label shared by the core and every provider.</summary>
    public const string ConduitFamily = "conduit";

    /// <summary>Id of the neutral core component every provider depends on.</summary>
    public const string CoreId = "conduit";

    /// <summary>Manifest of the neutral core: contracts, registry and pure logic. On by default.</summary>
    public static ConduitComponentManifest Core { get; } = new(
        CoreId, "0.1.0", [], ["feature:conduit"], EnabledByDefault: true);

    /// <summary>Creates the manifest of a provider component that depends only on the core.</summary>
    public static ConduitComponentManifest ForProvider(string providerId, bool enabledByDefault = false) =>
        new($"{CoreId}-{providerId}", "0.1.0", [CoreId], [$"conduit:provider:{providerId}"], enabledByDefault);
}
