using Microsoft.Extensions.Logging;

namespace Cdax.Conduit.Tailscale;

/// <summary>Compile-time logging delegates for the Tailscale module. Never pass addresses or secrets as arguments.</summary>
internal static partial class TailscaleLog
{
    [LoggerMessage(Level = LogLevel.Warning, EventId = 1, Message = "Overlay module {ModuleId} did not start: {Reason}")]
    public static partial void DidNotStart(ILogger logger, string moduleId, string reason);
}
