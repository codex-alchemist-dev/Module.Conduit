using Microsoft.Extensions.Logging;

namespace Cdax.Conduit.Security;

/// <summary>Compile-time logging delegates for limits and lockout. Never pass account ids, addresses or secrets.</summary>
internal static partial class ConduitLimitLog
{
    [LoggerMessage(Level = LogLevel.Error, EventId = 20, Message = "Rate limiter failed; the request was refused")]
    public static partial void LimiterFailed(ILogger logger, Exception exception);

    [LoggerMessage(Level = LogLevel.Error, EventId = 21, Message = "Lockout tracker failed; the request was refused")]
    public static partial void LockoutFailed(ILogger logger, Exception exception);

    [LoggerMessage(Level = LogLevel.Warning, EventId = 22, Message = "Limit port {Port} threw; the decision stands")]
    public static partial void PortFailed(ILogger logger, string port, Exception exception);
}
