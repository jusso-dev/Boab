using System.Text;
using Boab.Models;

namespace Boab.Core;

public sealed record GuidanceSource(string Title, string Url);

public sealed record GuidanceFinding(
    string Severity,
    string Action,
    string AssetName,
    string Reason,
    string Recommendation,
    List<string> Controls);

public sealed record GuidanceReport(
    string Profile,
    string Heading,
    List<GuidanceSource> Sources,
    List<GuidanceFinding> Findings,
    string? SystemName = null);

/// <summary>
/// Checks workspace inventory against published PQC guidance profiles
/// (NSA PP-26-4956, ASD ISM / LATICE 2026-2030, and NIST IR 8547).
/// </summary>
public static class Guidance
{
    public const string NsaAdvisoryUrl =
        "https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF";
    public const string AsdIsmCryptoUrl =
        "https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/ism/cyber-security-guidelines/guidelines-cryptography";
    public const string AsdPlanningPqcUrl =
        "https://www.cyber.gov.au/resources-business-and-government/governance-and-user-education/governance/planning-post-quantum-cryptography";
    public const string AsdVendorQuestionsUrl =
        "https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors";
    public const string NistIr8547Url =
        "https://csrc.nist.gov/pubs/ir/8547/ipd";
    public const string NistPqcProjectUrl =
        "https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization";

    public static string ParseProfile(string? raw)
    {
        var norm = (raw ?? "nsa-pqc-2026").Trim().ToLowerInvariant().Replace('_', '-');
        return norm switch
        {
            "" or "nsa-pqc-2026" or "nsa" or "pp-26-4956" => "nsa-pqc-2026",
            "asd-pqc" or "asd" or "asd-ism" or "acsc" or "latice" => "asd-pqc",
            "nist-ir-8547" or "nist" or "nist-pqc" or "ir-8547" => "nist-ir-8547",
            _ => throw new InvalidOperationException(
                $"unknown guidance profile: {raw} (expected nsa-pqc-2026, asd-pqc, or nist-ir-8547)")
        };
    }

    public static List<GuidanceSource> SourcesFor(string profile) => profile switch
    {
        "asd-pqc" =>
        [
            new GuidanceSource("ASD Information Security Manual (ISM): Guidelines for Cryptography", AsdIsmCryptoUrl),
            new GuidanceSource("ASD: Planning for post-quantum cryptography (LATICE framework)", AsdPlanningPqcUrl),
            new GuidanceSource("ASD, CISA, NSA: Post-quantum questions to ask your vendors", AsdVendorQuestionsUrl)
        ],
        "nist-ir-8547" =>
        [
            new GuidanceSource("NIST IR 8547 (ipd): Transition to Post-Quantum Cryptography Standards", NistIr8547Url),
            new GuidanceSource("NIST Post-Quantum Cryptography Standardisation (FIPS 203, 204, 205)", NistPqcProjectUrl),
            new GuidanceSource("ASD, CISA, NSA: Post-quantum questions to ask your vendors", AsdVendorQuestionsUrl)
        ],
        _ =>
        [
            new GuidanceSource("NSA CSA PP-26-4956: Immediate Actions to Push Toward Post-Quantum (December 2026)", NsaAdvisoryUrl),
            new GuidanceSource("ASD, CISA, NSA: Post-quantum questions to ask your vendors", AsdVendorQuestionsUrl)
        ]
    };

    public static string HeadingFor(string profile) => profile switch
    {
        "asd-pqc" => "ASD ISM and LATICE post-quantum transition check (2026/2028/2030)",
        "nist-ir-8547" => "NIST IR 8547 post-quantum transition check (2030/2035)",
        _ => "NSA post-quantum immediate actions check (PP-26-4956)"
    };

    public static List<GuidanceFinding> CheckNsaImmediateActions(BoabWorkspace ws) =>
        Check(ws, "nsa-pqc-2026").Findings;

    public static GuidanceReport Check(BoabWorkspace ws, string? rawProfile = null, string? systemFilter = null)
    {
        const long EndOf2030Unix = 1_924_992_000;
        var profile = ParseProfile(rawProfile);
        var systems = BoabWorkspace.LoadSystems(ws);
        var inventory = BoabWorkspace.LoadInventory(ws);
        string? scopedSystemName = null;
        if (!string.IsNullOrWhiteSpace(systemFilter))
        {
            var matched = BoabWorkspace.ResolveSystem(systems, systemFilter)
                ?? throw new InvalidOperationException($"system not found: {systemFilter}");
            scopedSystemName = matched.Name;
            inventory = inventory.Where(a => a.SystemId == matched.Id).ToList();
        }
        var today = DateTimeOffset.UtcNow;
        var nowUnix = today.ToUnixTimeSeconds();
        var findings = new List<GuidanceFinding>();

        static List<string> Controls(string prof, string category) => prof switch
        {
            "asd-pqc" => category switch
            {
                "broken" => ["ISM-0471", "ISM-1917"],
                "curve" => ["ISM-0471", "ISM-1991", "ISM-1917"],
                "tls" => ["ISM-1139", "ISM-0469", "ISM-1995", "ISM-1917"],
                "cert" => ["ISM-0471", "ISM-1991", "ISM-1917"],
                _ => ["ISM-0471", "ISM-1917"]
            },
            "nist-ir-8547" => category switch
            {
                "broken" => ["NIST IR 8547", "SP 800-131A"],
                "curve" => ["NIST IR 8547", "FIPS 204"],
                "tls" => ["NIST IR 8547", "FIPS 203", "SP 800-52r2"],
                "cert" => ["NIST IR 8547", "FIPS 204", "FIPS 205"],
                _ => ["NIST IR 8547", "FIPS 203", "FIPS 204", "FIPS 205"]
            },
            _ => category switch
            {
                "tls" => ["NSA PP-26-4956 Action 2", "CNSA 2.0", "CNSA 1.0"],
                "cert" => ["NSA PP-26-4956 Action 4", "CNSA 2.0"],
                _ => ["NSA PP-26-4956 Action 5", "CNSA 2.0"]
            }
        };

        var weights = BoabWorkspace.LoadConfig(ws).Scoring;
        foreach (var a in inventory)
        {
            if (a.MigrationStatus is MigrationStatus.Migrated or MigrationStatus.NotApplicable)
                continue;

            var sys = systems.FirstOrDefault(s => s.Id == a.SystemId);
            var score = Scoring.ScoreAsset(a, sys, today, weights);
            bool highValue = sys != null &&
                (sys.IsSoci || sys.Criticality is Criticality.MissionCritical or Criticality.Essential ||
                 sys.Classification is Classification.Protected or Classification.Secret or Classification.TopSecret);
            var algoLower = a.AlgorithmName.ToLowerInvariant();
            var curveLower = (a.ParameterSet["public_key_curve"]?.GetValue<string>() ?? "").ToLowerInvariant();
            bool nonApprovedCurve = algoLower.Contains("secp256k1") || algoLower.Contains("p-256k") ||
                                    algoLower.Contains("p256k") || algoLower.Contains("brainpool") ||
                                    algoLower == "sm2" || algoLower.Contains("sm2-") ||
                                    curveLower.Contains("secp256k1") || curveLower.Contains("brainpool") ||
                                    curveLower == "sm2" || curveLower == "p-192";

            if (score.AlgorithmVulnerability >= Scoring.ClassicallyBroken)
            {
                findings.Add(new GuidanceFinding(
                    "high",
                    "Immediate replacement of classically broken cryptography",
                    a.Name,
                    $"{a.AlgorithmName} is broken against classical attacks today",
                    score.RecommendedAction,
                    Controls(profile, "broken")));
            }
            else if (nonApprovedCurve)
            {
                var basis = profile switch
                {
                    "asd-pqc" => "not an ASD Approved Cryptographic Algorithm (AACA)",
                    "nist-ir-8547" => "not approved under NIST FIPS 186-5 or IR 8547",
                    _ => "not approved under CNSA 2.0 or CNSA 1.0"
                };
                var label = string.IsNullOrEmpty(curveLower) ? a.AlgorithmName : $"{a.AlgorithmName} ({a.ParameterSet["public_key_curve"]?.GetValue<string>()})";
                findings.Add(new GuidanceFinding(
                    "high",
                    "Replace non-approved elliptic curves",
                    a.Name,
                    $"{label} is {basis}",
                    "Replace with FIPS 204 (ML-DSA) or, as a short-term interim, NIST P-384.",
                    Controls(profile, "curve")));
            }
            else if (Scoring.IsTlsEndpoint(a) && a.PqcStatus is PqcStatus.Vulnerable or PqcStatus.Unknown)
            {
                var tlsVer = a.ParameterSet["tls_version"]?.GetValue<string>() ?? "TLS";
                var sev = tlsVer != "TLSv1.3" ? "high" : (highValue ? "medium" : "low");
                var target = profile switch
                {
                    "asd-pqc" => "Enable TLS 1.3 with ML-KEM-1024 (or ML-KEM-768 interim to 2030) before ASD 2028/2030 milestones.",
                    "nist-ir-8547" => "Enable TLS 1.3 with FIPS 203 (ML-KEM) hybrid key exchange ahead of NIST 2030 deprecation.",
                    _ => "Enable TLS 1.3 with X25519MLKEM768 / SecP384r1MLKEM1024 and TLS_AES_256_GCM_SHA384."
                };
                findings.Add(new GuidanceFinding(
                    sev,
                    "Move TLS services to TLS 1.3 with approved PQ hybrid profiles",
                    a.Name,
                    $"{tlsVer} negotiated classical key exchange ({a.ParameterSet["negotiated_group"]?.GetValue<string>() ?? "unknown"})",
                    target,
                    Controls(profile, "tls")));
            }
            else if (a.AssetType == AssetType.Certificate && a.PqcStatus is PqcStatus.Vulnerable or PqcStatus.Unknown)
            {
                long? notAfter = a.ParameterSet["not_after_unix"] is System.Text.Json.Nodes.JsonValue nv && nv.TryGetValue<long>(out var ts)
                    ? ts
                    : null;
                bool expired = notAfter.HasValue && notAfter.Value < nowUnix;
                bool past2030 = notAfter.HasValue && notAfter.Value >= EndOf2030Unix;
                var action = profile switch
                {
                    "asd-pqc" => "Plan PKI and certificate transition before ASD 2030 cessation",
                    "nist-ir-8547" => "Plan PKI transition to FIPS 204 (ML-DSA) ahead of NIST 2030/2035 deadlines",
                    _ => "Plan PKI and certificate agility for ML-DSA"
                };
                var sev = (expired || (past2030 && profile == "asd-pqc")) ? "high" : (highValue ? "medium" : "low");
                var reason = expired
                    ? $"Certificate expired and uses {a.AlgorithmName}"
                    : past2030
                        ? $"Certificate uses classical signature ({a.AlgorithmName}) and remains valid past 2030"
                        : $"Certificate uses classical signature ({a.AlgorithmName})";
                findings.Add(new GuidanceFinding(
                    sev,
                    action,
                    a.Name,
                    reason,
                    "Ensure automated renewal pipelines can transition to FIPS 204 (ML-DSA-87 preferred post-2030) once supported by CAs.",
                    Controls(profile, "cert")));
            }
            else if (a.PqcStatus == PqcStatus.Vulnerable)
            {
                var action = profile switch
                {
                    "asd-pqc" => "Transition asymmetric cryptography for ASD ISM 2028/2030 milestones",
                    "nist-ir-8547" => "Transition asymmetric cryptography to NIST FIPS 203/204/205",
                    _ => "Transition asymmetric cryptography to CNSA 2.0 / FIPS 203-205"
                };
                findings.Add(new GuidanceFinding(
                    score.TriageTier == 1 ? "high" : (score.TriageTier == 2 ? "medium" : "low"),
                    action,
                    a.Name,
                    $"{a.AlgorithmName} is quantum-vulnerable (Tier {score.TriageTier})",
                    score.RecommendedAction,
                    Controls(profile, "asymmetric")));
            }
        }

        findings = findings
            .OrderByDescending(f => SeverityRank(f.Severity))
            .ThenBy(f => f.AssetName, StringComparer.Ordinal)
            .ToList();

        return new GuidanceReport(profile, HeadingFor(profile), SourcesFor(profile), findings, scopedSystemName);
    }

    public static string RenderMarkdown(GuidanceReport report)
    {
        static string Esc(string s) => s.Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");
        int high = report.Findings.Count(f => f.Severity == "high");
        int med = report.Findings.Count(f => f.Severity == "medium");
        int low = report.Findings.Count(f => f.Severity == "low");

        var sb = new StringBuilder();
        sb.AppendLine($"# {report.Heading}");
        sb.AppendLine();
        sb.AppendLine($"- **Profile:** `{report.Profile}`");
        if (!string.IsNullOrWhiteSpace(report.SystemName))
            sb.AppendLine($"- **System:** {Esc(report.SystemName)}");
        sb.AppendLine($"- **Findings:** {report.Findings.Count} (high: {high}, medium: {med}, low: {low})");
        sb.AppendLine();

        if (report.Findings.Count == 0)
        {
            sb.AppendLine("_No guidance gaps detected._");
        }
        else
        {
            sb.AppendLine("| Severity | Action | Controls | Asset | Reason | Recommendation |");
            sb.AppendLine("| --- | --- | --- | --- | --- | --- |");
            foreach (var f in report.Findings)
            {
                var ctrls = f.Controls.Count == 0 ? "-" : string.Join(", ", f.Controls.Select(c => $"`{Esc(c)}`"));
                sb.AppendLine(
                    $"| `{f.Severity.ToUpperInvariant()}` | {Esc(f.Action)} | {ctrls} | {Esc(f.AssetName)} | {Esc(f.Reason)} | {Esc(f.Recommendation)} |");
            }
        }

        sb.AppendLine();
        sb.AppendLine("## Official sources");
        sb.AppendLine();
        foreach (var src in report.Sources)
        {
            sb.AppendLine($"- [{src.Title}]({src.Url})");
        }
        return sb.ToString();
    }

    public static int SeverityRank(string sev) => sev.ToLowerInvariant() switch
    {
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0
    };
}
