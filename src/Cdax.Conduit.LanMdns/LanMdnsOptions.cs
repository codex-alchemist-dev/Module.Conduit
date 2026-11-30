using System.Text.RegularExpressions;

namespace Cdax.Conduit.LanMdns;

/// <summary>
/// What the host must supply to advertise over mDNS. This library names no product: the DNS-SD service type and the
/// instance name both come from the host, and construction of <see cref="LanMdnsModule"/> fails fast without them.
/// </summary>
/// <param name="ServiceType">
/// DNS-SD service type in the form <c>_name._tcp.local</c> or <c>_name._udp.local</c> (RFC 6763 section 7: the service name
/// is 1 to 15 letters, digits or hyphens, with a letter, and no leading or trailing hyphen). For example <c>_conduit-sample._tcp.local</c>.
/// </param>
/// <param name="InstanceName">
/// Human-readable instance label, for example <c>sample-host</c>. Dots become hyphens and it is cut to 63 UTF-8 bytes.
/// </param>
/// <param name="Version">Version text published in the <c>ver</c> TXT entry. Control characters are removed.</param>
public sealed partial record LanMdnsOptions(string ServiceType, string InstanceName, string Version = "0.0.0")
{
    /// <summary>Throws <see cref="ArgumentException"/> naming the option when a required value is missing or malformed.</summary>
    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(ServiceType))
        {
            throw new ArgumentException("LanMdnsOptions.ServiceType is required, for example '_conduit-sample._tcp.local'.", nameof(ServiceType));
        }

        if (!ServiceTypePattern().IsMatch(ServiceType))
        {
            throw new ArgumentException(
                $"LanMdnsOptions.ServiceType '{ServiceType}' is not a DNS-SD service type. Expected '_name._tcp.local' or '_name._udp.local', " +
                "with a name of 1 to 15 letters, digits or hyphens that contains a letter and has no leading or trailing hyphen.",
                nameof(ServiceType));
        }

        if (string.IsNullOrWhiteSpace(InstanceName))
        {
            throw new ArgumentException("LanMdnsOptions.InstanceName is required, for example 'sample-host'.", nameof(InstanceName));
        }

        ArgumentNullException.ThrowIfNull(Version);
    }

    [GeneratedRegex(@"^_(?=[A-Za-z0-9-]{1,15}\._)(?=[A-Za-z0-9-]*[A-Za-z])[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\._(tcp|udp)\.local$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex ServiceTypePattern();
}
