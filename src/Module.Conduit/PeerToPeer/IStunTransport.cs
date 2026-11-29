using System.Net;

namespace Module.Conduit.PeerToPeer;

/// <summary>
/// Sends one STUN request to one server and returns the reply bytes, or null when nothing arrives in time. This is the
/// seam that tests replace and the host supplies its UDP transport for.
/// </summary>
public interface IStunTransport
{
    /// <summary>Sends <paramref name="request"/> to <paramref name="server"/> and waits up to <paramref name="timeout"/>.</summary>
    /// <returns>The first datagram from that server, or null on timeout.</returns>
    Task<byte[]?> ExchangeAsync(IPEndPoint server, byte[] request, TimeSpan timeout, CancellationToken cancellationToken);
}
