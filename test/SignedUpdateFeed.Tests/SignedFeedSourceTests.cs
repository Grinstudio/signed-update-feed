using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Velopack;
using Velopack.Exceptions;
using Velopack.Locators;
using Velopack.Logging;
using Velopack.Sources;
using TestKey = SignedUpdateFeed.Tests.UpdateFeedSignatureTests.TestKey;

namespace SignedUpdateFeed.Tests;

/// <summary>
/// Velopack sees the update feed only through <see cref="SignedFeedSource"/>: the feed it gets is the signed bytes, read
/// once; it downloads only what that feed lists; and it checks each package against the SHA-256 the signed feed gives.
/// The first part drives the source alone (files in memory); the second the real Velopack UpdateManager with Velopack's
/// test locator and a feed folder in the temporary directory; the third the same over HTTP from a server on 127.0.0.1.
/// No internet and no installed program are needed.
/// </summary>
public sealed class SignedFeedSourceTests
{
    private const string FeedName = "releases.win.json";
    private const string PackageName = "Example.App-1.0.1-full.nupkg";

    private sealed class Files
    {
        public Dictionary<string, byte[]> Content { get; } = new(StringComparer.Ordinal);
        public List<string> Reads { get; } = new();
        public List<string?> Queries { get; } = new();

        public SignedFeedSource.FeedFileReader Reader => (name, query, _) =>
        {
            Reads.Add(name);
            Queries.Add(query);
            return Task.FromResult(Content.TryGetValue(name, out var bytes) ? bytes : null);
        };
    }

    private sealed class RecordingPackages : IUpdateSource
    {
        public List<VelopackAsset> Downloads { get; } = new();

        public Task<VelopackAssetFeed> GetReleaseFeed(IVelopackLogger logger, string? appId, string channel, Guid? stagingId = null, VelopackAsset? latestLocalRelease = null) =>
            throw new InvalidOperationException("The package source must never be asked for a feed.");

        public Task DownloadReleaseEntry(IVelopackLogger logger, VelopackAsset releaseEntry, string localFile, Action<int> progress, CancellationToken cancelToken = default)
        {
            Downloads.Add(releaseEntry);
            return Task.CompletedTask;
        }
    }

    private sealed class NoLog : IVelopackLogger
    {
        public void Log(VelopackLogLevel level, string? message, Exception? exception)
        {
        }
    }

    private static string Sha256(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes)); // upper case, as vpk writes it

    private static byte[] Feed(string fileName, byte[] package, string version = "1.0.1") => Encoding.UTF8.GetBytes(
        "{\"Assets\":[{\"PackageId\":\"Example.App\",\"Version\":\"" + version + "\",\"Type\":\"Full\"," +
        $"\"FileName\":\"{fileName}\",\"SHA1\":\"{Convert.ToHexString(SHA1.HashData(package))}\",\"SHA256\":\"{Sha256(package)}\"," +
        $"\"Size\":{package.Length},\"NotesMarkdown\":\"\",\"NotesHTML\":\"\"}}]}}");

    private static (Files Files, RecordingPackages Packages, SignedFeedSource Source) Rig(TestKey key, byte[] feed, bool signed = true)
    {
        var files = new Files();
        files.Content[FeedName] = feed;
        if (signed) files.Content[FeedName + ".sig"] = key.SignatureFile(feed);
        var packages = new RecordingPackages();
        return (files, packages, new SignedFeedSource(files.Reader, packages, key.Trusted));
    }

    private static Task<VelopackAssetFeed> Check(SignedFeedSource source) => source.GetReleaseFeed(new NoLog(), "Example.App", "win");

    // --- The source alone ------------------------------------------------------------------------------------------------

    [Fact]
    public async Task ASignedFeed_IsReadOnce_AndVelopackGetsExactlyItsPackages()
    {
        using var key = new TestKey("u1");
        var package = RandomNumberGenerator.GetBytes(2048);
        var (files, _, source) = Rig(key, Feed(PackageName, package));

        var feed = await Check(source);

        var asset = Assert.Single(feed.Assets);
        Assert.Equal(PackageName, asset.FileName);
        Assert.Equal(Sha256(package), asset.SHA256);
        Assert.Equal(package.Length, asset.Size);
        Assert.Equal([FeedName, FeedName + ".sig"], files.Reads);
        Assert.Equal("u1", source.VerifiedKeyId);
    }

    [Fact]
    public async Task TheFeedRequest_CarriesWhatVelopacksWebSourceSent_TheSignatureRequestNothing()
    {
        using var key = new TestKey("u1");
        var (files, _, source) = Rig(key, Feed(PackageName, [1, 2, 3]));
        var installed = new VelopackAsset { PackageId = "Example.App", Version = SemanticVersion.Parse("1.0.0"), Type = VelopackAssetType.Full };

        await source.GetReleaseFeed(new NoLog(), "Example.App", "win", null, installed);

        Assert.Matches("^arch=[a-z0-9]+&os=win&rid=[a-z0-9-]+&id=Example\\.App&localVersion=1\\.0\\.0$", files.Queries[0]);
        Assert.Null(files.Queries[1]);
        Assert.DoesNotContain("localVersion", SignedFeedSource.FeedQuery(null));
    }

    [Fact]
    public async Task ABuildThatTrustsNoKey_NeverAsksTheServer()
    {
        using var key = new TestKey("u1");
        var files = new Files();
        files.Content[FeedName] = Feed(PackageName, [1, 2, 3]);
        files.Content[FeedName + ".sig"] = key.SignatureFile(files.Content[FeedName]);
        var source = new SignedFeedSource(files.Reader, new RecordingPackages(), new Dictionary<string, string>());

        var refused = await Assert.ThrowsAsync<UpdateRefusedException>(() => Check(source));

        Assert.Equal(("signature", "no_trusted_key"), (refused.Reason, refused.Detail));
        Assert.Empty(files.Reads);
    }

    [Fact]
    public async Task AFeedWithoutItsSignature_IsRefused_ButAFeedThatIsNotThereYet_IsAnOrdinaryFailure()
    {
        using var key = new TestKey("u1");
        var (_, _, unsigned) = Rig(key, Feed(PackageName, [1, 2, 3]), signed: false);
        var refused = await Assert.ThrowsAsync<UpdateRefusedException>(() => Check(unsigned));
        Assert.Equal(("signature", "missing"), (refused.Reason, refused.Detail));

        var empty = new SignedFeedSource(new Files().Reader, new RecordingPackages(), key.Trusted);
        await Assert.ThrowsAsync<FileNotFoundException>(() => Check(empty));
    }

    [Fact]
    public async Task AFeedSignedByAnotherKey_OrChangedAfterSigning_IsRefused()
    {
        using var key = new TestKey("u1");
        using var attacker = new TestKey("u9");
        var good = Feed(PackageName, [1, 2, 3]);
        var evil = Feed(PackageName, [6, 6, 6]);

        var (files, _, source) = Rig(key, good);
        files.Content[FeedName] = evil; // the feed replaced on the server, the old signature left next to it
        Assert.Equal("bad_signature", (await Assert.ThrowsAsync<UpdateRefusedException>(() => Check(source))).Detail);

        files.Content[FeedName + ".sig"] = attacker.SignatureFile(evil); // and signed with a key of the attacker's
        Assert.Equal("unknown_kid", (await Assert.ThrowsAsync<UpdateRefusedException>(() => Check(source))).Detail);
    }

    [Fact]
    public async Task AFeedSwappedAfterTheCheck_IsNeverUsed_TheDownloadTakesThePackageOfTheVerifiedFeed()
    {
        using var key = new TestKey("u1");
        var package = RandomNumberGenerator.GetBytes(1024);
        var (files, packages, source) = Rig(key, Feed(PackageName, package));
        var verified = Assert.Single((await Check(source)).Assets);

        // Between the check and the download the server serves another feed (any signature at all).
        var evilPackage = RandomNumberGenerator.GetBytes(1024);
        files.Content[FeedName] = Feed("Example.App-1.0.1-full.nupkg", evilPackage);
        files.Content[FeedName + ".sig"] = Encoding.ASCII.GetBytes("SUF1.u1.AAAA");
        var readsAtCheck = files.Reads.Count;

        await source.DownloadReleaseEntry(new NoLog(), verified, Path.Combine(Path.GetTempPath(), "never-written.nupkg"), _ => { });

        Assert.Equal(readsAtCheck, files.Reads.Count); // the feed is not read again
        var downloaded = Assert.Single(packages.Downloads);
        Assert.Equal(Sha256(package), downloaded.SHA256); // the hash Velopack will check the file against: the signed one

        // A package the verified feed does not list (the swapped feed's) is refused before any download.
        var evilAsset = verified with { SHA256 = Sha256(evilPackage) };
        var refused = await Assert.ThrowsAsync<UpdateRefusedException>(() =>
            source.DownloadReleaseEntry(new NoLog(), evilAsset, Path.Combine(Path.GetTempPath(), "never-written.nupkg"), _ => { }));
        Assert.Equal(("package", "not_in_signed_feed"), (refused.Reason, refused.Detail));
        Assert.Single(packages.Downloads);
    }

    [Fact]
    public async Task ACheckThatFails_ForgetsTheFeedVerifiedBefore()
    {
        using var key = new TestKey("u1");
        var (files, packages, source) = Rig(key, Feed(PackageName, [1, 2, 3]));
        var verified = Assert.Single((await Check(source)).Assets);

        files.Content.Remove(FeedName + ".sig");
        await Assert.ThrowsAsync<UpdateRefusedException>(() => Check(source));

        await Assert.ThrowsAsync<UpdateRefusedException>(() => source.DownloadReleaseEntry(new NoLog(), verified, "x.nupkg", _ => { }));
        Assert.Empty(packages.Downloads);
        Assert.Null(source.VerifiedKeyId);
    }

    [Theory]
    [InlineData("../Example.App-1.0.1-full.nupkg")]            // out of the feed folder
    [InlineData("..\\\\evil.nupkg")]
    [InlineData("https://evil.example/Example.App-1.0.1-full.nupkg")] // Velopack would fetch a full address as it is
    [InlineData("C:\\\\Windows\\\\evil.nupkg")]
    [InlineData("Example.App-1.0.1-full.exe")]
    public async Task EvenASignedFeed_MustNamePackagesOfItsOwnFolder(string fileName)
    {
        using var key = new TestKey("u1");
        var (_, _, source) = Rig(key, Feed(fileName, [1, 2, 3]));

        var refused = await Assert.ThrowsAsync<UpdateRefusedException>(() => Check(source));

        Assert.Equal(("feed", "unsafe_asset"), (refused.Reason, refused.Detail));
    }

    [Fact]
    public async Task ASignedFeedWithoutSha256_OrUnreadable_IsRefused()
    {
        using var key = new TestKey("u1");
        var noSha = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(Feed(PackageName, [1, 2, 3])).Replace("\"SHA256\":\"", "\"SHA256x\":\""));
        Assert.Equal("unsafe_asset", (await Assert.ThrowsAsync<UpdateRefusedException>(() => Check(Rig(key, noSha).Source))).Detail);

        var garbage = Encoding.UTF8.GetBytes("<html>hacked</html>");
        Assert.Equal("unreadable", (await Assert.ThrowsAsync<UpdateRefusedException>(() => Check(Rig(key, garbage).Source))).Detail);
    }

    // --- The real Velopack UpdateManager over a signed feed folder ---------------------------------------------------------

    private sealed class FeedFolder : IDisposable
    {
        public FeedFolder()
        {
            Root = Path.Combine(Path.GetTempPath(), "signed-feed-" + Guid.NewGuid().ToString("N"));
            Feed = Directory.CreateDirectory(Path.Combine(Root, "feed")).FullName;
            Packages = Directory.CreateDirectory(Path.Combine(Root, "packages")).FullName;
        }

        public string Root { get; }
        public string Feed { get; }
        public string Packages { get; }

        public void Write(string name, byte[] bytes) => File.WriteAllBytes(Path.Combine(Feed, name), bytes);

        public void Publish(TestKey key, byte[] package, string fileName = PackageName)
        {
            Write(fileName, package);
            var feed = SignedFeedSourceTests.Feed(fileName, package);
            Write(FeedName, feed);
            Write(FeedName + ".sig", key.SignatureFile(feed));
        }

        public UpdateManager Manager(IReadOnlyDictionary<string, string> trusted, string? feed = null) => new(
            SignedFeedSource.For(feed ?? Feed, trusted),
            new UpdateOptions { ExplicitChannel = UpdateFeedSignature.WindowsChannel },
            new TestVelopackLocator("Example.App.Test." + Guid.NewGuid().ToString("N")[..8], "1.0.0", Packages, new NoLog()));

        public void Dispose()
        {
            try { Directory.Delete(Root, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task Velopack_UpdatesFromASignedFolderFeed_ToTheExactPackageItLists()
    {
        using var key = new TestKey("u1");
        using var folder = new FeedFolder();
        var package = RandomNumberGenerator.GetBytes(4096);
        folder.Publish(key, package);
        var manager = folder.Manager(key.Trusted);

        var offer = await manager.CheckForUpdatesAsync();

        Assert.NotNull(offer);
        Assert.Equal("1.0.1", offer.TargetFullRelease.Version.ToString());
        Assert.Equal(package.Length, offer.TargetFullRelease.Size);

        // The feed on the "server" is swapped for another one after the check: Velopack keeps to the verified one.
        var evil = RandomNumberGenerator.GetBytes(4096);
        folder.Write("Example.App-1.0.1-evil.nupkg", evil);
        folder.Write(FeedName, Feed("Example.App-1.0.1-evil.nupkg", evil));

        await manager.DownloadUpdatesAsync(offer, _ => { });

        Assert.Equal(package, File.ReadAllBytes(Path.Combine(folder.Packages, PackageName)));
        Assert.False(File.Exists(Path.Combine(folder.Packages, "Example.App-1.0.1-evil.nupkg")));
    }

    [Fact]
    public async Task Velopack_ChecksThePackageAgainstTheSignedSha256_AndAChangedPackageIsRefused()
    {
        using var key = new TestKey("u1");
        using var folder = new FeedFolder();
        var package = RandomNumberGenerator.GetBytes(4096);
        folder.Publish(key, package);
        var manager = folder.Manager(key.Trusted);
        var offer = await manager.CheckForUpdatesAsync();
        Assert.NotNull(offer);

        // After the check the package itself is replaced (same name, same size, other bytes).
        var evil = RandomNumberGenerator.GetBytes(4096);
        folder.Write(PackageName, evil);

        await Assert.ThrowsAsync<ChecksumFailedException>(() => manager.DownloadUpdatesAsync(offer, _ => { }));

        Assert.False(File.Exists(Path.Combine(folder.Packages, PackageName)));
        Assert.Empty(Directory.GetFiles(folder.Packages, "*.nupkg"));
    }

    [Fact]
    public async Task Velopack_GetsNothingFromAnUnsignedFolderFeed_EvenThoughItsOwnFolderSourceWouldScanThePackages()
    {
        using var key = new TestKey("u1");
        using var folder = new FeedFolder();
        var package = RandomNumberGenerator.GetBytes(4096);
        folder.Publish(key, package);
        File.Delete(Path.Combine(folder.Feed, FeedName + ".sig"));
        var manager = folder.Manager(key.Trusted);

        var refused = await Assert.ThrowsAsync<UpdateRefusedException>(() => manager.CheckForUpdatesAsync());
        Assert.Equal(("signature", "missing"), (refused.Reason, refused.Detail));

        // Not even with no feed file at all (Velopack's SimpleFileSource would then trust whatever .nupkg lies there).
        File.Delete(Path.Combine(folder.Feed, FeedName));
        await Assert.ThrowsAsync<FileNotFoundException>(() => manager.CheckForUpdatesAsync());
        Assert.Empty(Directory.GetFiles(folder.Packages, "*.nupkg"));
    }

    // --- The web feed: Velopack's own HTTP downloader against a server on 127.0.0.1 -----------------------------------

    /// <summary>A minimal HTTP/1.1 server on the loopback address: serves the given files, 404 for anything else.</summary>
    private sealed class LoopbackServer : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stop = new();

        public LoopbackServer()
        {
            _listener.Start();
            BaseUri = new Uri($"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/dl/releases/");
            _ = AcceptAsync();
        }

        public Uri BaseUri { get; }
        public ConcurrentDictionary<string, byte[]> Files { get; } = new(StringComparer.Ordinal);
        public ConcurrentQueue<string> Requests { get; } = new();

        private async Task AcceptAsync()
        {
            while (!_stop.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await _listener.AcceptTcpClientAsync(_stop.Token); }
                catch (Exception) { return; }
                _ = Task.Run(() => ServeAsync(client));
            }
        }

        private async Task ServeAsync(TcpClient client)
        {
            using (client)
            {
                var stream = client.GetStream();
                using var reader = new StreamReader(stream, Encoding.ASCII, false, 4096, leaveOpen: true);
                var requestLine = await reader.ReadLineAsync();
                while (!string.IsNullOrEmpty(await reader.ReadLineAsync()))
                {
                }

                var target = requestLine?.Split(' ') is { Length: >= 2 } parts ? parts[1] : "/";
                Requests.Enqueue(target);
                var path = target.Split('?')[0];
                var name = path[(path.LastIndexOf('/') + 1)..];
                var found = Files.TryGetValue(name, out var body);
                body ??= Encoding.ASCII.GetBytes("not found");
                var head = Encoding.ASCII.GetBytes($"HTTP/1.1 {(found ? "200 OK" : "404 Not Found")}\r\nContent-Length: {body.Length}\r\n" +
                                                   "Content-Type: application/octet-stream\r\nConnection: close\r\n\r\n");
                await stream.WriteAsync(head);
                await stream.WriteAsync(body);
            }
        }

        public void Dispose()
        {
            _stop.Cancel();
            _listener.Stop();
        }
    }

    [Fact]
    public async Task TheWebReader_AsksForTheFeedWithVelopacksQuery_AndTakesA404AsNotThere()
    {
        using var server = new LoopbackServer();
        server.Files[FeedName] = [1, 2, 3];
        var read = SignedFeedSource.WebReader(server.BaseUri, new HttpClientFileDownloader());

        var feed = await read(FeedName, "arch=x64&os=win", CancellationToken.None);
        var signature = await read(FeedName + ".sig", null, CancellationToken.None);

        Assert.Equal([1, 2, 3], feed);
        Assert.Null(signature); // 404: "no signature", not a network failure
        var requests = server.Requests.ToArray();
        Assert.Equal("/dl/releases/releases.win.json?arch=x64&os=win", requests[0]);
        Assert.Contains("/dl/releases/releases.win.json.sig", requests);
        Assert.DoesNotContain(requests, r => r.StartsWith("/dl/releases/releases.win.json.sig?", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Velopack_OverHttp_UpdatesFromASignedFeed_AndRefusesItOnceTheSignatureIsGone()
    {
        using var key = new TestKey("u1");
        using var server = new LoopbackServer();
        using var folder = new FeedFolder(); // only its packages folder: the feed is served over HTTP
        var package = RandomNumberGenerator.GetBytes(8192);
        var feed = Feed(PackageName, package);
        server.Files[PackageName] = package;
        server.Files[FeedName] = feed;
        server.Files[FeedName + ".sig"] = key.SignatureFile(feed);
        var manager = folder.Manager(key.Trusted, server.BaseUri.AbsoluteUri);

        var offer = await manager.CheckForUpdatesAsync();
        Assert.NotNull(offer);
        await manager.DownloadUpdatesAsync(offer, _ => { });
        Assert.Equal(package, File.ReadAllBytes(Path.Combine(folder.Packages, PackageName)));
        Assert.Matches("^/dl/releases/releases\\.win\\.json\\?arch=[a-z0-9]+&os=win&rid=[a-z0-9-]+", server.Requests.First());

        server.Files.TryRemove(FeedName + ".sig", out _);
        var refused = await Assert.ThrowsAsync<UpdateRefusedException>(() => manager.CheckForUpdatesAsync());
        Assert.Equal(("signature", "missing"), (refused.Reason, refused.Detail));

        server.Files.TryRemove(FeedName, out _); // no feed at all: an ordinary failure, not a refusal
        var missing = await Assert.ThrowsAnyAsync<Exception>(() => manager.CheckForUpdatesAsync());
        Assert.Null(UpdateRefusedException.Find(missing));
    }

    [Fact]
    public async Task Velopack_RefusesAFeedSignedByAKeyThisBuildDoesNotTrust()
    {
        using var key = new TestKey("u1");
        using var other = new TestKey("u2");
        using var folder = new FeedFolder();
        folder.Publish(other, RandomNumberGenerator.GetBytes(4096));

        var refused = await Assert.ThrowsAsync<UpdateRefusedException>(() => folder.Manager(key.Trusted).CheckForUpdatesAsync());

        Assert.Equal(("signature", "unknown_kid"), (refused.Reason, refused.Detail));
    }
}
