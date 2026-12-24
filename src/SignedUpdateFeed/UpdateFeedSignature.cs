using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace SignedUpdateFeed;

/// <summary>
/// The offline signature of an update feed. The feed (<c>releases.win.json</c>) lists every package with its size and
/// SHA-256, so a signed feed pins the packages too, and the server that hosts it does not have to be trusted. Next to the
/// feed lies <c>releases.win.json.sig</c>, one ASCII line <c>SUF1.&lt;key id&gt;.&lt;signature&gt;</c>: ECDSA P-256 /
/// SHA-256, IEEE P1363 (64 bytes, base64url) over <see cref="Message"/>, which is <c>"SUF1\n" + feed file name + "\n"</c>
/// and then the exact bytes of the feed. Sign on a computer the server cannot reach; the program carries public keys only.
/// </summary>
public static class UpdateFeedSignature
{
    public const string Prefix = "SUF1";
    public const string SignatureSuffix = ".sig";

    /// <summary>Velopack's default channel on Windows.</summary>
    public const string WindowsChannel = "win";

    private const int MaxSignatureFileBytes = 512;
    private static readonly Regex KeyIdShape = new("^[A-Za-z0-9_-]{1,32}$", RegexOptions.CultureInvariant);
    private static readonly Regex ChannelShape = new("^[A-Za-z0-9_-]{1,32}$", RegexOptions.CultureInvariant);

    /// <summary>The feed of a channel, as Velopack names it: <c>releases.{channel}.json</c>.</summary>
    public static string FeedFileName(string? channel)
    {
        var name = string.IsNullOrWhiteSpace(channel) ? WindowsChannel : channel.Trim();
        if (!ChannelShape.IsMatch(name)) throw new ArgumentException($"Not a channel name: '{name}'.", nameof(channel));
        return $"releases.{name}.json";
    }

    public static string SignatureFileName(string feedFileName) => feedFileName + SignatureSuffix;

    /// <summary>What is signed: the format, the feed's file name (a feed of another channel does not pass for this one) and its exact bytes.</summary>
    public static byte[] Message(string feedFileName, ReadOnlySpan<byte> feed)
    {
        var head = Encoding.ASCII.GetBytes($"{Prefix}\n{feedFileName}\n");
        var message = new byte[head.Length + feed.Length];
        head.CopyTo(message, 0);
        feed.CopyTo(message.AsSpan(head.Length));
        return message;
    }

    /// <summary>The signature line for a feed. For the release script, never for the program itself.</summary>
    public static string Sign(string feedFileName, byte[] feed, string keyId, ECDsa privateKey)
    {
        if (!KeyIdShape.IsMatch(keyId)) throw new ArgumentException($"Not a key id: '{keyId}'.", nameof(keyId));
        var signature = privateKey.SignData(Message(feedFileName, feed), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return $"{Prefix}.{keyId}.{Base64Url(signature)}";
    }

    /// <summary>
    /// Checks the signature file against the exact feed bytes. <see cref="FeedSignatureProblem.None"/> only when the
    /// signature is well formed, names a trusted key and verifies; <paramref name="keyId"/> then names that key.
    /// </summary>
    public static FeedSignatureProblem Check(string feedFileName, byte[] feed, byte[]? signatureFile,
        IReadOnlyDictionary<string, string> trustedKeys, out string? keyId)
    {
        keyId = null;
        if (trustedKeys.Count == 0) return FeedSignatureProblem.NoTrustedKey;
        if (signatureFile is null) return FeedSignatureProblem.Missing;
        if (signatureFile.Length == 0 || signatureFile.Length > MaxSignatureFileBytes) return FeedSignatureProblem.Malformed;

        var bytes = signatureFile.AsSpan();
        if (bytes.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF])) bytes = bytes[3..];
        foreach (var b in bytes)
        {
            // Printable ASCII and line ends only (a text editor's BOM is allowed above, nothing else).
            if (b is not (>= 0x20 and <= 0x7E or (byte)'\r' or (byte)'\n' or (byte)'\t')) return FeedSignatureProblem.Malformed;
        }

        var line = Encoding.ASCII.GetString(bytes).Trim();
        if (line.Length == 0 || line.Contains('\n') || line.Contains('\r') || line.Contains(' ') || line.Contains('\t')) return FeedSignatureProblem.Malformed;
        var parts = line.Split('.');
        if (parts.Length != 3 || parts[0] != Prefix || !KeyIdShape.IsMatch(parts[1])) return FeedSignatureProblem.Malformed;

        byte[] signature;
        try
        {
            signature = FromBase64Url(parts[2]);
        }
        catch (FormatException)
        {
            return FeedSignatureProblem.Malformed;
        }

        if (signature.Length != 64) return FeedSignatureProblem.Malformed;
        if (!trustedKeys.TryGetValue(parts[1], out var spki)) return FeedSignatureProblem.UnknownKey;

        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(Convert.FromBase64String(spki), out _);
            if (!key.VerifyData(Message(feedFileName, feed), signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                return FeedSignatureProblem.BadSignature;
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            return FeedSignatureProblem.BadSignature;
        }

        keyId = parts[1];
        return FeedSignatureProblem.None;
    }

    /// <summary>A short word for a log line.</summary>
    public static string Detail(FeedSignatureProblem problem) => problem switch
    {
        FeedSignatureProblem.NoTrustedKey => "no_trusted_key",
        FeedSignatureProblem.Missing => "missing",
        FeedSignatureProblem.Malformed => "malformed",
        FeedSignatureProblem.UnknownKey => "unknown_kid",
        FeedSignatureProblem.BadSignature => "bad_signature",
        _ => "ok",
    };

    internal static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    internal static byte[] FromBase64Url(string text)
    {
        if (text.Length == 0 || text.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))) throw new FormatException("Not base64url.");
        var s = text.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(s.PadRight(s.Length + (4 - s.Length % 4) % 4, '='));
    }
}
