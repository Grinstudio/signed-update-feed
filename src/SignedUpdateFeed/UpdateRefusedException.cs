namespace SignedUpdateFeed;

/// <summary>
/// An update the program will not take: the feed's signature does not verify (<c>reason=signature</c>), the signed feed
/// is not usable (<c>feed</c>), or a package is not the one the signed feed lists (<c>package</c>). Nothing is downloaded
/// or installed after it.
/// </summary>
public sealed class UpdateRefusedException(string reason, string detail, Exception? inner = null)
    : Exception($"Update refused: {reason} ({detail}).", inner)
{
    public string Reason { get; } = reason;
    public string Detail { get; } = detail;

    /// <summary>The refusal behind an exception (it may come wrapped), or null.</summary>
    public static UpdateRefusedException? Find(Exception? ex)
    {
        for (var depth = 0; ex is not null && depth < 8; depth++)
        {
            if (ex is UpdateRefusedException refused) return refused;
            if (ex is AggregateException { InnerExceptions.Count: 1 } aggregate) ex = aggregate.InnerExceptions[0];
            else ex = ex.InnerException;
        }

        return null;
    }
}
