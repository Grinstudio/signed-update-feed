namespace SignedUpdateFeed;

/// <summary>Why a feed's signature is not accepted (<see cref="None"/>: it is).</summary>
public enum FeedSignatureProblem
{
    None,

    /// <summary>This build trusts no update key: no feed is ever accepted.</summary>
    NoTrustedKey,

    /// <summary>The feed has no <c>.sig</c> next to it.</summary>
    Missing,

    Malformed,

    /// <summary>Signed with a key this build does not trust.</summary>
    UnknownKey,

    /// <summary>The signature does not match these feed bytes (the feed or the signature was changed).</summary>
    BadSignature,
}
