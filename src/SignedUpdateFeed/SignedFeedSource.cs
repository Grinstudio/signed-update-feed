using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Velopack;
using Velopack.Logging;
using Velopack.Sources;

namespace SignedUpdateFeed;

/// <summary>
/// The update feed as Velopack sees it, but only once its offline signature verifies (<see cref="UpdateFeedSignature"/>).
/// <see cref="GetReleaseFeed"/> reads <c>releases.{channel}.json</c> and its <c>.sig</c> itself, as bytes, checks the
/// signature against the keys this build trusts and parses those same bytes — nothing is read
/// twice, so the server cannot hand one feed to the check and another to Velopack. Velopack then works only from that
/// feed: <c>DownloadUpdatesAsync</c> never reads it again and checks every package's size and SHA-256 against it.
/// <see cref="DownloadReleaseEntry"/> fetches only packages the last verified feed lists (from the same folder, by its
/// plain file name). No trusted key, no <c>.sig</c>, a bad signature or an unknown key id: <see cref="UpdateRefusedException"/>
/// and nothing is downloaded. A web address and a local folder follow the same rules.
/// </summary>
public sealed class SignedFeedSource : IUpdateSource
{
    /// <summary>
    /// One file of the feed folder: its bytes, or null when it is not there (404, no such file). Other failures throw.
    /// <paramref name="query"/> (the feed request only, a web feed only) is what Velopack's own web source sent with it.
    /// </summary>
    public delegate Task<byte[]?> FeedFileReader(string fileName, string? query, CancellationToken ct);

    private const double FeedTimeoutMinutes = 2;
    private static readonly Regex Sha256Shape = new("^[0-9A-Fa-f]{64}$", RegexOptions.CultureInvariant);

    private readonly FeedFileReader _read;
    private readonly IUpdateSource _packages;
    private readonly IReadOnlyDictionary<string, string> _trustedKeys;
    private readonly object _sync = new();
    private VerifiedPackage[] _verified = [];

    private sealed record VerifiedPackage(string FileName, string Sha256, long Size);

    /// <param name="read">Reads the feed and its signature (bytes as served).</param>
    /// <param name="packages">Downloads a package by its file name from the same place (Velopack's simple source).</param>
    /// <param name="trustedKeys">Key id → base64 SubjectPublicKeyInfo (ECDSA P-256).</param>
    public SignedFeedSource(FeedFileReader read, IUpdateSource packages, IReadOnlyDictionary<string, string> trustedKeys)
    {
        _read = read;
        _packages = packages;
        _trustedKeys = trustedKeys;
    }

    /// <summary>The key id of the last feed that verified, or null.</summary>
    public string? VerifiedKeyId { get; private set; }

    /// <summary>A feed at an http(s) address or in a folder, checked against <paramref name="trustedKeys"/>.</summary>
    public static SignedFeedSource For(string feed, IReadOnlyDictionary<string, string> trustedKeys)
    {
        if (Uri.TryCreate(feed, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp))
        {
            var baseUri = uri.AbsoluteUri.EndsWith('/') ? uri : new Uri(uri.AbsoluteUri + "/");
            var downloader = new HttpClientFileDownloader();
            return new SignedFeedSource(WebReader(baseUri, downloader), new SimpleWebSource(baseUri, downloader), trustedKeys);
        }

        var folder = new DirectoryInfo(feed);
        return new SignedFeedSource(FolderReader(folder.FullName), new SimpleFileSource(folder), trustedKeys);
    }

    /// <summary>A file next to <paramref name="baseUri"/>; 404 — not there.</summary>
    internal static FeedFileReader WebReader(Uri baseUri, IFileDownloader downloader) => async (fileName, query, ct) =>
    {
        ct.ThrowIfCancellationRequested();
        var address = new Uri(baseUri, fileName).AbsoluteUri + (string.IsNullOrEmpty(query) ? "" : "?" + query);
        try
        {
            return await downloader.DownloadBytes(address, null, FeedTimeoutMinutes).ConfigureAwait(false);
        }
        catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }
    };

    /// <summary>A file of a local folder; a missing file (or folder) — not there.</summary>
    internal static FeedFileReader FolderReader(string folder) => (fileName, _, ct) =>
    {
        ct.ThrowIfCancellationRequested();
        var path = Path.Combine(folder, fileName);
        return Task.FromResult(File.Exists(path) ? File.ReadAllBytes(path) : null);
    };

    public async Task<VelopackAssetFeed> GetReleaseFeed(IVelopackLogger logger, string? appId, string channel, Guid? stagingId = null,
        VelopackAsset? latestLocalRelease = null)
    {
        // A new check forgets the last verified feed first: a failed one leaves nothing to download from.
        lock (_sync)
        {
            _verified = [];
            VerifiedKeyId = null;
        }

        // A build that trusts no key never asks the server at all.
        if (_trustedKeys.Count == 0) throw new UpdateRefusedException("signature", UpdateFeedSignature.Detail(FeedSignatureProblem.NoTrustedKey));

        var feedName = UpdateFeedSignature.FeedFileName(channel);
        var feed = await _read(feedName, FeedQuery(latestLocalRelease), CancellationToken.None).ConfigureAwait(false)
                   ?? throw new FileNotFoundException($"The update feed {feedName} is not there yet.");
        var signature = await _read(UpdateFeedSignature.SignatureFileName(feedName), null, CancellationToken.None).ConfigureAwait(false);

        var problem = UpdateFeedSignature.Check(feedName, feed, signature, _trustedKeys, out var keyId);
        if (problem != FeedSignatureProblem.None) throw new UpdateRefusedException("signature", UpdateFeedSignature.Detail(problem));

        // The very bytes that verified, nothing read again.
        var parsed = Parse(feed);
        lock (_sync)
        {
            _verified = parsed.Assets.Select(a => new VerifiedPackage(a.FileName, a.SHA256, a.Size)).ToArray();
            VerifiedKeyId = keyId;
        }

        return parsed;
    }

    public Task DownloadReleaseEntry(IVelopackLogger logger, VelopackAsset releaseEntry, string localFile, Action<int> progress,
        CancellationToken cancelToken = default)
    {
        ArgumentNullException.ThrowIfNull(releaseEntry);
        VerifiedPackage[] verified;
        lock (_sync) verified = _verified;

        // Velopack asks only for packages of the feed it got from GetReleaseFeed; anything else is refused before any download.
        var listed = verified.Any(v => string.Equals(v.FileName, releaseEntry.FileName, StringComparison.Ordinal)
                                       && string.Equals(v.Sha256, releaseEntry.SHA256, StringComparison.OrdinalIgnoreCase)
                                       && v.Size == releaseEntry.Size);
        if (!listed) throw new UpdateRefusedException("package", "not_in_signed_feed");
        return _packages.DownloadReleaseEntry(logger, releaseEntry, localFile, progress, cancelToken);
    }

    /// <summary>
    /// The query Velopack's own web source sends with the feed request (arch, os, rid, and the installed package id and
    /// version), so that a server that reads it keeps working. A static file host ignores it. It is not signed.
    /// </summary>
    internal static string FeedQuery(VelopackAsset? latestLocalRelease)
    {
        var parts = new List<string>
        {
            "arch=" + RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant(),
            "os=win",
            "rid=" + Uri.EscapeDataString(RuntimeInformation.RuntimeIdentifier),
        };
        if (latestLocalRelease is { PackageId: { Length: > 0 } id, Version: { } version })
        {
            parts.Add("id=" + Uri.EscapeDataString(id));
            parts.Add("localVersion=" + Uri.EscapeDataString(version.ToString()));
        }

        return string.Join("&", parts);
    }

    /// <summary>
    /// The signed feed as Velopack's assets. Even a signed feed must name each package by a plain <c>.nupkg</c> file name of
    /// this folder (no path, no address) with its SHA-256 and size: Velopack checks the SHA-256 only when the feed has one.
    /// </summary>
    internal static VelopackAssetFeed Parse(byte[] feed)
    {
        VelopackAssetFeed? parsed;
        try
        {
            var text = Encoding.UTF8.GetString(feed);
            parsed = VelopackAssetFeed.FromJson(text.TrimStart('\uFEFF'));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            throw new UpdateRefusedException("feed", "unreadable", ex);
        }

        if (parsed?.Assets is not { } assets) throw new UpdateRefusedException("feed", "unreadable");
        foreach (var asset in assets)
        {
            if (asset is null || asset.Version is null || !IsPlainPackageName(asset.FileName)
                || asset.SHA256 is null || !Sha256Shape.IsMatch(asset.SHA256) || asset.Size <= 0)
            {
                throw new UpdateRefusedException("feed", "unsafe_asset");
            }
        }

        return parsed;
    }

    private static bool IsPlainPackageName(string? name) =>
        !string.IsNullOrEmpty(name) && name.Length <= 200
        && name.EndsWith(".nupkg", StringComparison.OrdinalIgnoreCase)
        && !name.StartsWith('.') && !name.Contains("..", StringComparison.Ordinal)
        && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_' or '+');
}
