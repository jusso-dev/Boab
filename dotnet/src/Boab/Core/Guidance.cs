using Boab.Models;

namespace Boab.Core;

public sealed record GuidanceFinding(string Severity, string Action, string AssetName, string Reason, string Recommendation);

/// <summary>Checks inventory against NSA CSA PP-26-4956 immediate PQC actions.</summary>
public static class Guidance
{
    public static List<GuidanceFinding> CheckNsaImmediateActions(BoabWorkspace ws)
    {
        var systems = BoabWorkspace.LoadSystems(ws);
        var inventory = BoabWorkspace.LoadInventory(ws);
        var today = DateTimeOffset.UtcNow;
        var findings = new List<GuidanceFinding>();

        foreach (var a in inventory)
        {
            var sys = systems.FirstOrDefault(s => s.Id == a.SystemId);
            var score = Scoring.ScoreAsset(a, sys, today);
            bool highValue = sys != null && (sys.IsSoci || sys.Criticality is Criticality.MissionCritical or Criticality.Essential);

            if (score.AlgorithmVulnerability >= Scoring.ClassicallyBroken)
            {
                findings.Add(new GuidanceFinding(
                    "high",
                    "Immediate replacement of classically broken cryptography",
                    a.Name,
                    $"{a.AlgorithmName} is broken against classical attacks today",
                    score.RecommendedAction));
            }
            else if (Scoring.IsTlsEndpoint(a) && a.PqcStatus is PqcStatus.Vulnerable or PqcStatus.Unknown)
            {
                var tlsVer = a.ParameterSet["tls_version"]?.GetValue<string>() ?? "TLS";
                var sev = tlsVer != "TLSv1.3" ? "high" : (highValue ? "medium" : "low");
                findings.Add(new GuidanceFinding(
                    sev,
                    "Move TLS services to TLS 1.3 with approved PQ hybrid profiles",
                    a.Name,
                    $"{tlsVer} negotiated classical key exchange ({a.ParameterSet["negotiated_group"]?.GetValue<string>() ?? "unknown"})",
                    "Enable TLS 1.3 with X25519MLKEM768 / SecP384r1MLKEM1024 and TLS_AES_256_GCM_SHA384."));
            }
            else if (a.AssetType == AssetType.Certificate && a.PqcStatus == PqcStatus.Vulnerable)
            {
                findings.Add(new GuidanceFinding(
                    highValue ? "medium" : "low",
                    "Plan PKI and certificate agility for ML-DSA",
                    a.Name,
                    $"Certificate uses classical signature ({a.AlgorithmName})",
                    "Ensure automated renewal pipelines can transition to FIPS 204 (ML-DSA) once supported by CAs."));
            }
            else if (a.PqcStatus == PqcStatus.Vulnerable)
            {
                findings.Add(new GuidanceFinding(
                    score.TriageTier == 1 ? "high" : (score.TriageTier == 2 ? "medium" : "low"),
                    "Transition asymmetric cryptography to CNSA 2.0 / FIPS 203-205",
                    a.Name,
                    $"{a.AlgorithmName} is quantum-vulnerable (Tier {score.TriageTier})",
                    score.RecommendedAction));
            }
        }
        return findings;
    }

    public static int SeverityRank(string sev) => sev.ToLowerInvariant() switch
    {
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0
    };
}
