using System.Net;

namespace Module.Conduit.LanMdns;

/// <summary>Source of the host's candidate LAN IPv4 addresses. Tests use a fake.</summary>
public interface ILanAddressSource
{
    /// <summary>Returns the addresses to publish, in a stable order, without duplicates.</summary>
    IReadOnlyList<IPAddress> GetLanAddresses();
}
