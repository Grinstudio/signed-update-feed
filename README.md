# signed-update-feed

A desktop program that updates itself trusts whoever controls the download server. This library removes
that trust for programs that use [Velopack](https://velopack.io): the list of updates is signed offline,
and nothing is downloaded until the signature verifies.

C#, .NET 10.

## In plain words

Many desktop programs update themselves: they ask a server for the new version and install it. If someone
breaks into that server, they can hand malware to every user. Here each release list carries a signature
made on a computer that the server cannot reach. The program checks it first and refuses a list or
a package that was changed, even if the server itself is under someone else's control. What it does not
stop is listed under [Limits](#limits).

Useful for small teams that ship a Windows program from ordinary web hosting and cannot assume that the
hosting will never be broken into.

## The problem

Velopack reads a feed, `releases.win.json`, with the name, size and SHA-256 of every package, and checks
each package against it. But the feed and the packages lie on the same server. Someone who gets into the
hosting account can replace both, and every installed copy will accept the result.

## How it works

```mermaid
flowchart LR
    K[Private key, offline] --> S[releases.win.json.sig]
    F[releases.win.json] --> S
    F --> C{Signature valid for a trusted key?}
    S --> C
    C -- no --> R[Refused, nothing is downloaded]
    C -- yes --> V[Velopack gets these same bytes]
    V --> P[Package checked against the signed SHA-256]
```

- **One extra file.** `releases.win.json.sig` holds one line, `SUF1.<key id>.<signature>`: ECDSA P-256 with
  SHA-256 over the format name, the feed's file name and the exact bytes of the feed.
- **Nothing is read twice.** The bytes that verified are the bytes that are parsed, so the server cannot
  show one feed to the check and another to Velopack.
- **Only listed packages.** Even a signed feed must name plain `.nupkg` files of its own folder, each with a
  SHA-256 and a size. Anything else is refused before a download.
- **Key change.** The program carries a set of public keys by id, so a new key can ship before the old one
  is retired.
- **No key, no updates.** A build without trusted keys never contacts the server.

`SignedFeedSource` implements Velopack's `IUpdateSource`, so `UpdateManager` works as usual:

```csharp
var trusted = new Dictionary<string, string> { ["key-2026"] = "<base64 SubjectPublicKeyInfo>" };
var manager = new UpdateManager(SignedFeedSource.For("https://example.com/releases/", trusted));
var update = await manager.CheckForUpdatesAsync(); // throws UpdateRefusedException if the signature is not valid
```

The release script signs the feed with `UpdateFeedSignature.Sign`, on a computer that the server cannot
reach.

## Why it is built this way

- **One signature covers everything.** Velopack already checks each package against the SHA-256 in the feed.
  Signing the feed therefore protects every package too, with no need to sign or re-read large files.
- **The exact bytes are signed, not the JSON.** The same JSON can be written in many ways, and deciding which
  form counts is a known source of holes. Bytes are either the same or not.
- **It fits into what exists.** The library is one implementation of Velopack's own `IUpdateSource`. The
  updater, the installer and the hosting stay as they are; the server only gets one more small file.
- **Doubt means no.** A missing key, a missing signature, an unknown key and a damaged file all end the same
  way: nothing is downloaded. The exception names the reason, so support can tell them apart.

The price: a release needs one more step, and the private key has to be kept safe.

## Tests

```
dotnet test test/SignedUpdateFeed.Tests
```

28 tests. Most attack the check: changed feeds, changed signatures, another key under a trusted id, a feed
swapped after the check. Five run Velopack's real `UpdateManager`, four on a folder and one over HTTP on
127.0.0.1.

## Limits

- **Replay.** The server can keep serving an older feed that was signed correctly, and so hide a newer
  version. The feed carries no date.
- A stolen private key can sign anything until a build without its public half is installed.
- This does not replace code signing of the installer: the first installation is not covered.

## Where it comes from

Extracted and generalised from a larger private product. The code was written with AI coding agents
under my direction.

## Licence

[MIT](LICENSE)
