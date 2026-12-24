using System.Security.Cryptography;
using System.Text;

namespace SignedUpdateFeed.Tests;

/// <summary>
/// The offline signature of the update feed (<see cref="UpdateFeedSignature"/>): only the exact feed bytes, signed by a key
/// this build trusts, pass. Keys are made here, in memory; nothing reaches Velopack or the network.
/// </summary>
public sealed class UpdateFeedSignatureTests
{
    private const string FeedName = "releases.win.json";

    internal sealed class TestKey : IDisposable
    {
        public TestKey(string kid)
        {
            Kid = kid;
            Key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            Spki = Convert.ToBase64String(Key.ExportSubjectPublicKeyInfo());
        }

        public string Kid { get; }
        public ECDsa Key { get; }
        public string Spki { get; }
        public IReadOnlyDictionary<string, string> Trusted => new Dictionary<string, string> { [Kid] = Spki };
        public byte[] SignatureFile(byte[] feed, string feedName = FeedName) => Encoding.ASCII.GetBytes(UpdateFeedSignature.Sign(feedName, feed, Kid, Key) + "\n");
        public void Dispose() => Key.Dispose();
    }

    internal static byte[] SampleFeed(string sha = "AB", long size = 1234) => Encoding.UTF8.GetBytes(
        "{\"Assets\":[{\"PackageId\":\"Example.App\",\"Version\":\"1.0.1\",\"Type\":\"Full\"," +
        $"\"FileName\":\"Example.App-1.0.1-full.nupkg\",\"SHA1\":\"00\",\"SHA256\":\"{sha}\",\"Size\":{size}}}]}}");

    private static FeedSignatureProblem Check(byte[] feed, byte[]? signature, IReadOnlyDictionary<string, string> trusted, string feedName = FeedName) =>
        UpdateFeedSignature.Check(feedName, feed, signature, trusted, out _);

    [Fact]
    public void ASignedFeed_Verifies_AndNamesItsKey()
    {
        using var key = new TestKey("key-2026");
        var feed = SampleFeed();

        var problem = UpdateFeedSignature.Check(FeedName, feed, key.SignatureFile(feed), key.Trusted, out var kid);

        Assert.Equal(FeedSignatureProblem.None, problem);
        Assert.Equal("key-2026", kid);
        var line = Encoding.ASCII.GetString(key.SignatureFile(feed)).Trim();
        Assert.Matches("^SUF1\\.key-2026\\.[A-Za-z0-9_-]{86}$", line); // 64 bytes of signature, base64url
    }

    [Fact]
    public void AChangedFeed_DoesNotVerify_EvenByOneByte()
    {
        using var key = new TestKey("u1");
        var feed = SampleFeed(sha: "AB");
        var signature = key.SignatureFile(feed);

        Assert.Equal(FeedSignatureProblem.BadSignature, Check(SampleFeed(sha: "AC"), signature, key.Trusted));      // another package hash
        Assert.Equal(FeedSignatureProblem.BadSignature, Check(SampleFeed(size: 1235), signature, key.Trusted));     // another size
        Assert.Equal(FeedSignatureProblem.BadSignature, Check([.. feed, (byte)' '], signature, key.Trusted));        // one byte more
        Assert.Equal(FeedSignatureProblem.BadSignature, Check(feed[..^1], signature, key.Trusted));                   // one byte less
    }

    [Fact]
    public void AChangedSignature_DoesNotVerify()
    {
        using var key = new TestKey("u1");
        var feed = SampleFeed();
        var line = Encoding.ASCII.GetString(key.SignatureFile(feed)).Trim();
        var parts = line.Split('.');
        var sig = UpdateFeedSignature.FromBase64Url(parts[2]);
        sig[10] ^= 0x01;
        var flipped = Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}.{UpdateFeedSignature.Base64Url(sig)}");

        Assert.Equal(FeedSignatureProblem.BadSignature, Check(feed, flipped, key.Trusted));
        Assert.Equal(FeedSignatureProblem.Malformed, Check(feed, Encoding.ASCII.GetBytes(line[..^4]), key.Trusted));        // cut short
        Assert.Equal(FeedSignatureProblem.Malformed, Check(feed, Encoding.ASCII.GetBytes("SUF2" + line[4..]), key.Trusted)); // another format
        Assert.Equal(FeedSignatureProblem.Malformed, Check(feed, Encoding.ASCII.GetBytes(line + ".x"), key.Trusted));
        Assert.Equal(FeedSignatureProblem.Malformed, Check(feed, Encoding.ASCII.GetBytes(line + "\n" + line), key.Trusted)); // two lines
        Assert.Equal(FeedSignatureProblem.Malformed, Check(feed, [], key.Trusted));
        Assert.Equal(FeedSignatureProblem.Malformed, Check(feed, Encoding.UTF8.GetBytes(line + "é"), key.Trusted));   // not ASCII
    }

    [Fact]
    public void AKeyThisBuildDoesNotTrust_IsRefused_AsAreTheKeyIdsOfOtherKeys()
    {
        using var trusted = new TestKey("u1");
        using var stranger = new TestKey("u2");
        using var impostor = new TestKey("u1"); // the trusted key id, another key (someone who made their own "u1")
        var feed = SampleFeed();

        Assert.Equal(FeedSignatureProblem.UnknownKey, Check(feed, stranger.SignatureFile(feed), trusted.Trusted));
        Assert.Equal(FeedSignatureProblem.BadSignature, Check(feed, impostor.SignatureFile(feed), trusted.Trusted));
    }

    [Fact]
    public void AMissingSignature_AndABuildWithoutKeys_AreRefused()
    {
        using var key = new TestKey("u1");
        var feed = SampleFeed();

        Assert.Equal(FeedSignatureProblem.Missing, Check(feed, null, key.Trusted));
        // A build without keys trusts nothing: not even a well-signed feed passes.
        Assert.Equal(FeedSignatureProblem.NoTrustedKey, Check(feed, key.SignatureFile(feed), new Dictionary<string, string>()));
    }

    [Fact]
    public void AFeedSignedForAnotherChannel_DoesNotPassForThisOne()
    {
        using var key = new TestKey("u1");
        var feed = SampleFeed();

        Assert.Equal(FeedSignatureProblem.BadSignature, Check(feed, key.SignatureFile(feed, "releases.osx.json"), key.Trusted, "releases.win.json"));
        Assert.Equal(FeedSignatureProblem.None, Check(feed, key.SignatureFile(feed, "releases.osx.json"), key.Trusted, "releases.osx.json"));
    }

    [Fact]
    public void TheSignatureFile_MayEndWithALineBreak_OrStartWithABom_ButNothingElse()
    {
        using var key = new TestKey("u1");
        var feed = SampleFeed();
        var line = Encoding.ASCII.GetString(key.SignatureFile(feed)).Trim();

        Assert.Equal(FeedSignatureProblem.None, Check(feed, Encoding.ASCII.GetBytes(line), key.Trusted));
        Assert.Equal(FeedSignatureProblem.None, Check(feed, Encoding.ASCII.GetBytes(line + "\r\n"), key.Trusted));
        Assert.Equal(FeedSignatureProblem.None, Check(feed, [0xEF, 0xBB, 0xBF, .. Encoding.ASCII.GetBytes(line)], key.Trusted));
        Assert.Equal(FeedSignatureProblem.Malformed, Check(feed, Encoding.ASCII.GetBytes("# comment\n" + line), key.Trusted));
        Assert.Equal(FeedSignatureProblem.Malformed, Check(feed, new byte[600], key.Trusted));
    }

    [Fact]
    public void TheMessage_IsTheFormat_TheFeedName_AndTheExactBytes()
    {
        var message = UpdateFeedSignature.Message("releases.win.json", [1, 2, 3]);

        Assert.Equal([.. Encoding.ASCII.GetBytes("SUF1\nreleases.win.json\n"), 1, 2, 3], message);
        Assert.Equal("releases.win.json", UpdateFeedSignature.FeedFileName("win"));
        Assert.Equal("releases.win.json", UpdateFeedSignature.FeedFileName(null));
        Assert.Throws<ArgumentException>(() => UpdateFeedSignature.FeedFileName("../win"));
    }

    [Fact]
    public void ARefusal_IsFound_EvenWhenWrapped()
    {
        var refused = new UpdateRefusedException("signature", "missing");

        Assert.Same(refused, UpdateRefusedException.Find(refused));
        Assert.Same(refused, UpdateRefusedException.Find(new InvalidOperationException("x", refused)));
        Assert.Same(refused, UpdateRefusedException.Find(new AggregateException(refused)));
        Assert.Null(UpdateRefusedException.Find(new HttpRequestException("404")));
        Assert.Null(UpdateRefusedException.Find(null));
    }
}
