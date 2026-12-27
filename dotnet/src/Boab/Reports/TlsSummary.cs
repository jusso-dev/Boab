using System.Text.Json.Nodes;
using Boab.Models;

namespace Boab.Reports;

/// <summary>What the newest scan of each TLS target found, for the PDF report.</summary>
internal sealed class TlsSummary
{
    public sealed record Endpoint(string Target, string? System)
    {
        public bool Succeeded { get; init; }
        public string? Error { get; init; }
        public string? Version { get; init; }
        public string? Cipher { get; init; }
        public string? Group { get; init; }
        public PqcStatus Status { get; init; } = PqcStatus.Unknown;
        public string? LeafKey { get; init; }
        public string? LeafIssuer { get; init; }
        public DateTimeOffset? LeafExpiry { get; init; }
        public int ChainLength { get; init; }
    }

    public sealed record ChainCertificate(string Subject, string Key, string Signature, long NotAfter, string Fingerprint);

    public List<Endpoint> Endpoints { get; } = [];
    /// <summary>Intermediates and roots, by subject.</summary>
    public SortedDictionary<string, ChainCertificate> Chain { get; } = new(StringComparer.Ordinal);
    public SortedDictionary<string, int> LeafIssuers { get; } = new(StringComparer.Ordinal);
    public int Verified { get; private set; }
    public int Failed => Endpoints.Count - Verified;
    public int Tls13 { get; private set; }
    public int Hybrid { get; private set; }
    /// <summary>`--probe-pqc` got a definite answer from every verified endpoint.</summary>
    public bool AllProbed => _probed == Verified;
    public DateTimeOffset? EarliestExpiry { get; private set; }
    private int _probed;

    public static TlsSummary Of(IEnumerable<Scan> scans, IEnumerable<(CryptoAsset Asset, BoabSystem? System)> assets)
    {
        var systems = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (asset, system) in assets)
        {
            if (system is null) continue;
            if (Text(asset.ParameterSet, "target") is { } target) systems.TryAdd(target, system.Name);
            if (asset.Name.IndexOf('|') is >= 0 and var bar) systems.TryAdd(asset.Name[..bar], system.Name);
            if (asset.Name.IndexOf('@') is >= 0 and var at)
            {
                systems.TryAdd(asset.Name[(at + 1)..] + ":443", system.Name);
                systems.TryAdd(asset.Name[(at + 1)..], system.Name);
            }
        }
        var latest = new SortedDictionary<string, Scan>(StringComparer.Ordinal);
        foreach (var scan in scans.Where(s => s.ScanType == ScanType.TlsEndpoint))
            if (!latest.TryGetValue(scan.Target, out var previous) || scan.StartedAt >= previous.StartedAt) latest[scan.Target] = scan;
        var summary = new TlsSummary();
        foreach (var (target, scan) in latest) summary.Add(scan, new Endpoint(target, systems.GetValueOrDefault(target)));
        return summary;
    }

    private void Add(Scan scan, Endpoint endpoint)
    {
        List<JsonObject> Evidence(string kind) => scan.Findings.Select(f => f.Evidence).Where(e => Text(e, "kind") == kind).ToList();
        if (scan.Status != ScanStatus.Completed || Evidence("tls_endpoint") is not [var seen, ..])
        {
            Endpoints.Add(endpoint with { Error = scan.ErrorMessage });
            return;
        }
        Verified++;
        var version = Text(seen, "tls_version");
        if (version == "TLSv1.3") Tls13++;
        if (Text(seen, "pqc_probe") is "supported" or "not_supported") _probed++;
        var status = EnumParsing.ParsePqcStatus(Text(seen, "pqc_status") ?? "") ?? PqcStatus.Unknown;
        if (status is PqcStatus.Hybrid or PqcStatus.Resistant) Hybrid++;

        var certificates = Evidence("tls_certificate");
        endpoint = endpoint with { Succeeded = true, Version = version, Cipher = Text(seen, "cipher_suite"), Group = Text(seen, "negotiated_group"), Status = status, ChainLength = certificates.Count };
        if (certificates is [var leaf, ..])
        {
            var issuer = Text(leaf, "issuer") ?? "-";
            issuer = CommonName(issuer) ?? issuer;
            LeafIssuers[issuer] = LeafIssuers.GetValueOrDefault(issuer) + 1;
            var expiry = Number(leaf, "not_after_unix") is { } at ? FromUnix(at) : null;
            if (expiry is { } e && (EarliestExpiry is not { } earliest || e < earliest)) EarliestExpiry = e;
            endpoint = endpoint with { LeafKey = KeyLabel(leaf), LeafIssuer = issuer, LeafExpiry = expiry };
        }
        Endpoints.Add(endpoint);
        foreach (var c in certificates.Skip(1))
        {
            if (Text(c, "fingerprint_sha256") is not { Length: > 0 } fingerprint) continue;
            var subject = Text(c, "subject") ?? "";
            Chain.TryAdd(subject, new ChainCertificate(subject, KeyLabel(c), Text(c, "signature_algorithm") ?? "unknown", Number(c, "not_after_unix") ?? 0, fingerprint));
        }
    }

    /// <summary>The headline panel when every scan in the workspace is a TLS scan.</summary>
    public (string Tone, string Posture, string Headline, string Big, string Caption) Hero(int broken, int tier1)
    {
        if (Verified == 0)
            return ("warning", "No verified HTTPS endpoints", $"{Failed} TLS endpoint scan(s) did not complete a verified handshake. Inspect failure reasons below.", "0%", "of endpoints completed TLS verification");
        string Share(int part) => Core.CanonicalJson.Fixed(part * 100f / Verified) + "%";
        var hybridCaption = $"of verified HTTPS endpoints negotiate PQ hybrid KEX ({Hybrid}/{Verified})";
        if (Hybrid == Verified && Failed == 0)
            return ("hybrid", "PQ hybrid transport enabled", $"All <strong>{Verified} verified HTTPS endpoints</strong> negotiate TLS 1.3 with post-quantum hybrid key exchange. All observed leaf certificates remain classical WebPKI pending public CA ML-DSA issuance.", "100%", hybridCaption);
        if (Hybrid > 0)
            return ("warning", "Partial PQ transport adoption", $"<strong>{Tls13} of {Verified} verified HTTPS endpoints</strong> negotiate TLS 1.3 ({Hybrid} with post-quantum hybrid key exchange, {Verified - Hybrid} without). {(Failed > 0 ? $"{Failed} additional target(s) could not be verified." : "")} Observed leaf certificates remain classical pending public CA ML-DSA rollout.", Share(Hybrid), hybridCaption);
        return (
            broken > 0 || tier1 > 0 ? "critical" : Failed > 0 || Tls13 < Verified ? "warning" : "serious",
            broken > 0 ? "Classically weak TLS detected" : Tls13 == Verified ? "Modern TLS 1.3 · Classical baseline" : "Classical TLS baseline",
            $"<strong>{Tls13} of {Verified} verified HTTPS endpoints</strong> negotiate TLS 1.3 ({Verified - Tls13} TLS 1.2-only; {broken} broken classical findings). {(Failed > 0 ? $"{Failed} target(s) did not complete a verified handshake." : "")} "
            + (AllProbed ? "Boab&rsquo;s post-quantum probe found no server that accepts an ML-KEM group." : "This does not rule out post-quantum support: run <code>boab scan tls --probe-pqc</code> to test for it."),
            Share(Tls13), $"of verified HTTPS endpoints negotiate TLS 1.3 ({Tls13}/{Verified})");
    }

    public List<string> Actions(DateTimeOffset today)
    {
        var actions = new List<string>();
        if (Verified - Hybrid is > 0 and var without)
            actions.Add($"<strong>Enable TLS 1.3 ML-KEM hybrid key exchange.</strong> {without} verified HTTPS endpoint(s) did not negotiate post-quantum key exchange. {(AllProbed ? "Boab&rsquo;s post-quantum probe confirmed that none of them accepts an ML-KEM group yet." : "Run <code>boab scan tls --probe-pqc</code> to see which of them also accept a post-quantum group.")} Turn on <code>X25519MLKEM768</code> or <code>SecP384r1MLKEM1024</code> where it is missing.");
        if (Failed > 0)
            actions.Add($"<strong>Review {Failed} failed or unreachable TLS target(s).</strong> Confirm whether endpoints returning connection timeouts or certificate trust errors are retired, non-HTTPS services, or misconfigured custom domains.");
        if (Chain.Values.Count(c => ExpiresSoon(c, today)) is > 0 and var soon)
            actions.Add($"<strong>Prepare for intermediate CA rotation &amp; certificate agility.</strong> {soon} observed intermediate certificate(s) expire within 12 months. Verify automated ACME/renewal pipelines across your CAs are ready to swap cleanly to future FIPS 204 (ML-DSA) chains.");
        actions.Add("<strong>Extend inventory beyond external TLS.</strong> Complement this external baseline with internal <code>boab scan codebase</code>, <code>boab scan host</code>, <code>boab scan certs</code>, and <code>boab scan kms</code> runs to satisfy the full ASD 2026 inventory milestone.");
        return actions;
    }

    public static bool ExpiresSoon(ChainCertificate c, DateTimeOffset today) => c.NotAfter > 0 && c.NotAfter < today.ToUnixTimeSeconds() + 365 * 86_400;

    public static DateTimeOffset? FromUnix(long seconds) =>
        seconds >= DateTimeOffset.MinValue.ToUnixTimeSeconds() && seconds <= DateTimeOffset.MaxValue.ToUnixTimeSeconds() ? DateTimeOffset.FromUnixTimeSeconds(seconds) : null;

    public static string? CommonName(string name) => name.Split(',').Select(p => p.Trim()).FirstOrDefault(p => p.StartsWith("CN=", StringComparison.Ordinal))?[3..];

    private static string KeyLabel(JsonObject certificate) =>
        (Text(certificate, "public_key_algorithm") ?? "Unknown") + (Number(certificate, "public_key_bits") is { } bits ? $"-{bits}" : "");

    private static string? Text(JsonObject o, string key) => o[key] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
    private static long? Number(JsonObject o, string key) => o[key] is JsonValue v && v.TryGetValue<long>(out var n) ? n : null;
}
