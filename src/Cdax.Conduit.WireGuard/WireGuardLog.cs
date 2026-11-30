using Microsoft.Extensions.Logging;

namespace Cdax.Conduit.WireGuard;

/// <summary>Compile-time logging delegates for the WireGuard module. Never pass addresses or secrets as arguments.</summary>
internal static partial class WireGuardLog
{
    [LoggerMessage(Level = LogLevel.Warning, EventId = 1, Message = "Overlay module {ModuleId} did not start: {Reason}")]
    public static partial void DidNotStart(ILogger logger, string moduleId, string reason);
}
