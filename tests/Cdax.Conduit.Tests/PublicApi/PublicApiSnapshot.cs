using System.Reflection;

namespace Cdax.Conduit.Tests.PublicApi;

/// <summary>
/// Public surface snapshot shared by every Conduit test project (linked in, so no test-only package is needed). The checked-in
/// snapshot lists every exported type and each public member it declares. Regenerate on purpose with
/// <c>CDAX_CONDUIT_WRITE_API=1</c>.
/// </summary>
internal static class PublicApiSnapshot
{
    public static void Verify(Assembly library, string snapshotPath)
    {
        var actual = PublicSurface(library);
        snapshotPath = Resolve(snapshotPath);

        if (Environment.GetEnvironmentVariable("CDAX_CONDUIT_WRITE_API") == "1")
        {
            File.WriteAllLines(snapshotPath, actual);
        }

        var expected = File.ReadAllLines(snapshotPath);
        Assert.Equal(expected, actual);
    }

    /// <summary>
    /// A deterministic CI build rewrites <c>[CallerFilePath]</c> to <c>/_/...</c>, so the checked-in path may not exist. Then the
    /// part from <c>tests/</c> onward is looked up from the test assembly folder upward.
    /// </summary>
    private static string Resolve(string snapshotPath)
    {
        if (File.Exists(snapshotPath) || Environment.GetEnvironmentVariable("CDAX_CONDUIT_WRITE_API") == "1" && Directory.Exists(Path.GetDirectoryName(snapshotPath)))
        {
            return snapshotPath;
        }

        var normalized = snapshotPath.Replace('\\', '/');
        var index = normalized.LastIndexOf("/tests/", StringComparison.Ordinal);
        if (index < 0)
        {
            return snapshotPath;
        }

        var relative = normalized[(index + 1)..];
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, relative);
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        return snapshotPath;
    }

    public static string[] OutsideNamespace(Assembly library, string prefix) =>
        library.GetExportedTypes()
            .Where(t => t.Namespace is null || !t.Namespace.StartsWith(prefix, StringComparison.Ordinal))
            .Select(t => t.FullName ?? t.Name)
            .ToArray();

    public static string[] PublicSurface(Assembly library)
    {
        var lines = new List<string>();
        foreach (var type in library.GetExportedTypes().OrderBy(t => t.FullName, StringComparer.Ordinal))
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
}
