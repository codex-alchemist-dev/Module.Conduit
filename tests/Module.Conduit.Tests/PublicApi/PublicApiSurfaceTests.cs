using System.Reflection;
using System.Runtime.CompilerServices;

namespace Cdax.Conduit.Tests.PublicApi;

/// <summary>
/// Guards the public surface of Module.Conduit. The checked-in snapshot lists every exported type and each
/// public member it declares. A change to the surface fails here until the snapshot is regenerated on purpose
/// with <c>MODULE_CONDUIT_WRITE_API=1</c>, so a breaking change cannot slip into a consumer unnoticed.
/// </summary>
public sealed class PublicApiSurfaceTests
{
    private static readonly Assembly _library = typeof(ConduitRegistry).Assembly;

    private static readonly string _snapshotPath = FindSnapshot();

    // The compile-time file path is rewritten by deterministic builds in CI, so walk up from the test output to the checked-in file.
    private static string FindSnapshot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, "tests", "Module.Conduit.Tests", "PublicApi", "PublicApi.txt");
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        return Path.Combine(Path.GetDirectoryName(ThisFile()) ?? ".", "PublicApi.txt");
    }

    [Fact]
    public void Public_surface_matches_the_checked_in_snapshot()
    {
        var actual = PublicSurface();

        if (Environment.GetEnvironmentVariable("MODULE_CONDUIT_WRITE_API") == "1")
        {
            File.WriteAllLines(_snapshotPath, actual);
        }

        var expected = File.ReadAllLines(_snapshotPath);
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void Every_exported_type_is_in_the_cdax_conduit_namespace()
    {
        var outside = _library.GetExportedTypes()
            .Where(t => t.Namespace is null || !t.Namespace.StartsWith("Cdax.Conduit", StringComparison.Ordinal))
            .Select(t => t.FullName)
            .ToArray();

        Assert.Empty(outside);
    }

    [Fact]
    public void Public_surface_has_no_compiler_generated_members_leaking_out()
    {
        var leaked = PublicSurface().Where(line => line.Contains('<')).ToArray();

        Assert.Empty(leaked);
    }

    private static string[] PublicSurface()
    {
        var lines = new List<string>();
        foreach (var type in _library.GetExportedTypes().OrderBy(t => t.FullName, StringComparer.Ordinal))
        {
            lines.Add($"{Kind(type)} {type.FullName}");

            var members = type
                .GetMembers(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly)
                .Where(IsSurfaceMember)
                .Select(m => $"    {MemberKind(m)} {m.Name}")
                .Distinct(StringComparer.Ordinal)
                .OrderBy(s => s, StringComparer.Ordinal);

            lines.AddRange(members);
        }

        return lines.ToArray();
    }

    // Compiler-generated members (record clone and equality helpers, accessor bodies, lambda closures) carry
    // names with '<' or '$' or are marked special-name; only real declared members belong in the snapshot.
    private static bool IsSurfaceMember(MemberInfo member)
    {
        if (member.Name.Contains('<') || member.Name.Contains('$')) return false;
        if (member is MethodBase method && method.IsSpecialName && !method.IsConstructor) return false;
        return true;
    }

    private static string Kind(Type type)
    {
        if (type.IsInterface) return "interface";
        if (type.IsEnum) return "enum";
        if (type.IsValueType) return IsRecord(type) ? "record struct" : "struct";
        if (IsRecord(type)) return "record";
        if (type.IsAbstract && type.IsSealed) return "static class";
        if (type.IsAbstract) return "abstract class";
        return "class";
    }

    private static bool IsRecord(Type type) => type.GetMethod("<Clone>$") is not null;

    private static string MemberKind(MemberInfo member) => member switch
    {
        ConstructorInfo => "ctor",
        MethodInfo => "method",
        PropertyInfo => "property",
        FieldInfo => "field",
        EventInfo => "event",
        _ => "member",
    };

    private static string ThisFile([CallerFilePath] string path = "") => path;
}
