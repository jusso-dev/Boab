using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Boab.Models;

public static class BoabJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        Converters =
        {
            new SnakeCaseEnumConverterFactory(),
            new FlexibleDateTimeOffsetConverter(),
            new FlexibleNullableDateTimeOffsetConverter()
        }
    };

    public static readonly JsonSerializerOptions CompactOptions = new()
    {
        WriteIndented = false,
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        Converters =
        {
            new SnakeCaseEnumConverterFactory(),
            new FlexibleDateTimeOffsetConverter(),
            new FlexibleNullableDateTimeOffsetConverter()
        }
    };
}

/// <summary>Parses standard ISO-8601 / RFC 3339 timestamps as well as Rust/PowerShell extended 6-digit year timestamps (e.g. "+002028-03-01T00:00:00.000000000Z").</summary>
public sealed class FlexibleDateTimeOffsetConverter : JsonConverter<DateTimeOffset>
{
    internal static DateTimeOffset ParseFlexible(string raw)
    {
        var s = raw.Trim();
        // Rust `time::serde::iso8601` serialises positive years as "+00YYYY-..."
        if (s.Length >= 8 && s[0] == '+' && s[1] == '0' && s[2] == '0' && char.IsDigit(s[3]) && s[7] == '-')
            s = s[3..];
        return DateTimeOffset.Parse(s, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
    }

    public override DateTimeOffset Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var raw = reader.GetString() ?? throw new JsonException("Expected ISO-8601 timestamp string");
        return ParseFlexible(raw);
    }

    public override void Write(Utf8JsonWriter writer, DateTimeOffset value, JsonSerializerOptions options) =>
        writer.WriteStringValue(Core.CanonicalJson.Time(value));
}

public sealed class FlexibleNullableDateTimeOffsetConverter : JsonConverter<DateTimeOffset?>
{
    public override DateTimeOffset? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null) return null;
        var raw = reader.GetString();
        return string.IsNullOrWhiteSpace(raw) ? null : FlexibleDateTimeOffsetConverter.ParseFlexible(raw);
    }

    public override void Write(Utf8JsonWriter writer, DateTimeOffset? value, JsonSerializerOptions options)
    {
        if (value is null) writer.WriteNullValue();
        else writer.WriteStringValue(Core.CanonicalJson.Time(value.Value));
    }
}

/// <summary>Plan target dates, which the Rust edition writes with a six-digit year and nine fraction digits.</summary>
public sealed class PlanDateConverter : JsonConverter<DateTimeOffset?>
{
    private static readonly FlexibleNullableDateTimeOffsetConverter Reader = new();

    public override DateTimeOffset? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        Reader.Read(ref reader, typeToConvert, options);

    public override void Write(Utf8JsonWriter writer, DateTimeOffset? value, JsonSerializerOptions options)
    {
        if (value is null) writer.WriteNullValue();
        else writer.WriteStringValue(value.Value.UtcDateTime.ToString("'+00'yyyy-MM-dd'T'HH:mm:ss.fffffff'00Z'", CultureInfo.InvariantCulture));
    }
}

/// <summary>Priorities, which the Rust edition holds in 32 bits and always writes with a decimal point.</summary>
public sealed class PriorityConverter : JsonConverter<double>
{
    public override double Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) => reader.GetDouble();

    public override void Write(Utf8JsonWriter writer, double value, JsonSerializerOptions options) =>
        writer.WriteRawValue(Core.CanonicalJson.Score(value).ToJsonString());
}

/// <summary>Serializes enums in snake_case matching Rust serde's rename_all = "snake_case".</summary>
public sealed class SnakeCaseEnumConverterFactory : JsonConverterFactory
{
    public override bool CanConvert(Type typeToConvert) => typeToConvert.IsEnum;

    public override JsonConverter CreateConverter(Type typeToConvert, JsonSerializerOptions options)
    {
        var convType = typeof(SnakeCaseEnumConverter<>).MakeGenericType(typeToConvert);
        return (JsonConverter)Activator.CreateInstance(convType)!;
    }

    private sealed class SnakeCaseEnumConverter<TEnum> : JsonConverter<TEnum> where TEnum : struct, Enum
    {
        private static readonly Dictionary<TEnum, string> ToWire = new();
        private static readonly Dictionary<string, TEnum> FromWire = new(StringComparer.OrdinalIgnoreCase);

        static SnakeCaseEnumConverter()
        {
            foreach (var val in Enum.GetValues<TEnum>())
            {
                var name = val.ToString();
                string wire = name switch
                {
                    "Y2026" => "y2026",
                    "Y2028" => "y2028",
                    "Y2030" => "y2030",
                    _ => ToSnake(name)
                };
                ToWire[val] = wire;
                FromWire[wire] = val;
                FromWire[name] = val;
                FromWire[wire.Replace('_', '-')] = val;
            }
        }

        private static string ToSnake(string s)
        {
            var sb = new System.Text.StringBuilder();
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (char.IsUpper(c) && i > 0) sb.Append('_');
                sb.Append(char.ToLowerInvariant(c));
            }
            return sb.ToString();
        }

        public override TEnum Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            var raw = reader.GetString() ?? "";
            if (FromWire.TryGetValue(raw.Trim(), out var v)) return v;
            throw new JsonException($"Unknown {typeof(TEnum).Name} value: {raw}");
        }

        public override void Write(Utf8JsonWriter writer, TEnum value, JsonSerializerOptions options)
        {
            writer.WriteStringValue(ToWire[value]);
        }
    }
}

public enum Classification
{
    Unofficial,
    Official,
    OfficialSensitive,
    Protected,
    Secret,
    TopSecret
}

public enum Criticality
{
    Low,
    Standard,
    Essential,
    MissionCritical
}

public enum AssetType
{
    Algorithm,
    Certificate,
    Key,
    ProtocolEndpoint,
    LibraryDependency
}

public enum Primitive
{
    BlockCipher,
    StreamCipher,
    Hash,
    Signature,
    KeyAgreement,
    Kem,
    Pke,
    Mac,
    Drbg
}

public enum PqcStatus
{
    Vulnerable,
    Hybrid,
    Resistant,
    SymmetricOk,
    Unknown
}

public enum MigrationDifficulty
{
    Trivial,
    Low,
    Medium,
    High,
    HardwareLocked
}

public enum MigrationStatus
{
    NotStarted,
    Planned,
    InProgress,
    Migrated,
    NotApplicable
}

public enum TargetMilestone
{
    Y2026,
    Y2028,
    Y2030
}

public enum ScanType
{
    Codebase,
    TlsEndpoint,
    CertificateStore,
    HostCrypto,
    KmsListing
}

public enum ScanStatus
{
    Queued,
    Running,
    Completed,
    Failed,
    Cancelled
}

public enum SourceType
{
    File,
    Url,
    CertSubject,
    Host
}

public enum Confidence
{
    Low,
    Medium,
    High
}

public enum FindingStatus
{
    New,
    Confirmed,
    FalsePositive,
    Ignored
}

public enum PlanItemStatus
{
    Pending,
    InProgress,
    Complete,
    Deferred,
    NotApplicable
}

public static class EnumParsing
{
    public static Classification? ParseClassification(string s) => s.Trim().ToLowerInvariant() switch
    {
        "unofficial" => Classification.Unofficial,
        "official" => Classification.Official,
        "official_sensitive" or "official-sensitive" => Classification.OfficialSensitive,
        "protected" => Classification.Protected,
        "secret" => Classification.Secret,
        "top_secret" or "top-secret" => Classification.TopSecret,
        _ => null
    };

    public static Criticality? ParseCriticality(string s) => s.Trim().ToLowerInvariant() switch
    {
        "low" => Criticality.Low,
        "standard" => Criticality.Standard,
        "essential" => Criticality.Essential,
        "mission_critical" or "mission-critical" => Criticality.MissionCritical,
        _ => null
    };

    public static PqcStatus? ParsePqcStatus(string s) => s.Trim().ToLowerInvariant() switch
    {
        "vulnerable" => PqcStatus.Vulnerable,
        "hybrid" => PqcStatus.Hybrid,
        "resistant" => PqcStatus.Resistant,
        "symmetric_ok" or "symmetric-ok" or "symmetricok" => PqcStatus.SymmetricOk,
        "unknown" => PqcStatus.Unknown,
        _ => null
    };

    public static MigrationDifficulty? ParseDifficulty(string s) => s.Trim().ToLowerInvariant() switch
    {
        "trivial" => MigrationDifficulty.Trivial,
        "low" => MigrationDifficulty.Low,
        "medium" => MigrationDifficulty.Medium,
        "high" => MigrationDifficulty.High,
        "hardware_locked" or "hardware-locked" => MigrationDifficulty.HardwareLocked,
        _ => null
    };

    public static MigrationStatus? ParseMigrationStatus(string s) => s.Trim().ToLowerInvariant() switch
    {
        "not_started" or "not-started" => MigrationStatus.NotStarted,
        "planned" => MigrationStatus.Planned,
        "in_progress" or "in-progress" => MigrationStatus.InProgress,
        "migrated" => MigrationStatus.Migrated,
        "not_applicable" or "not-applicable" => MigrationStatus.NotApplicable,
        _ => null
    };

    public static PlanItemStatus? ParsePlanItemStatus(string s) => s.Trim().ToLowerInvariant().Replace('-', '_') switch
    {
        "pending" => PlanItemStatus.Pending,
        "in_progress" => PlanItemStatus.InProgress,
        "complete" => PlanItemStatus.Complete,
        "deferred" => PlanItemStatus.Deferred,
        "not_applicable" => PlanItemStatus.NotApplicable,
        _ => null
    };

    public static TargetMilestone? ParseMilestone(string s) => s.Trim() switch
    {
        "2026" or "y2026" or "Y2026" => TargetMilestone.Y2026,
        "2028" or "y2028" or "Y2028" => TargetMilestone.Y2028,
        "2030" or "y2030" or "Y2030" => TargetMilestone.Y2030,
        _ => null
    };

    public static int Year(this TargetMilestone m) => m switch
    {
        TargetMilestone.Y2026 => 2026,
        TargetMilestone.Y2028 => 2028,
        TargetMilestone.Y2030 => 2030,
        _ => 2030
    };

    public static string WireName(this Classification c) => c switch
    {
        Classification.Unofficial => "unofficial",
        Classification.Official => "official",
        Classification.OfficialSensitive => "official_sensitive",
        Classification.Protected => "protected",
        Classification.Secret => "secret",
        Classification.TopSecret => "top_secret",
        _ => "official"
    };

    public static string ProtectiveLabel(this Classification c) => c switch
    {
        Classification.Unofficial => "UNOFFICIAL",
        Classification.Official => "OFFICIAL",
        Classification.OfficialSensitive => "OFFICIAL: Sensitive",
        Classification.Protected => "PROTECTED",
        Classification.Secret => "SECRET",
        Classification.TopSecret => "TOP SECRET",
        _ => "OFFICIAL"
    };

    public static string WireName(this Criticality c) => c switch
    {
        Criticality.Low => "low",
        Criticality.Standard => "standard",
        Criticality.Essential => "essential",
        Criticality.MissionCritical => "mission_critical",
        _ => "standard"
    };

    public static string WireName(this MigrationStatus m) => JsonNamingPolicy.SnakeCaseLower.ConvertName(m.ToString());
    public static string WireName(this PlanItemStatus s) => JsonNamingPolicy.SnakeCaseLower.ConvertName(s.ToString());
    public static string WireName(this AssetType t) => JsonNamingPolicy.SnakeCaseLower.ConvertName(t.ToString());
    public static string WireName(this Primitive p) => JsonNamingPolicy.SnakeCaseLower.ConvertName(p.ToString());
    public static string WireName(this PqcStatus s) => s switch
    {
        PqcStatus.Vulnerable => "vulnerable",
        PqcStatus.Hybrid => "hybrid",
        PqcStatus.Resistant => "resistant",
        PqcStatus.SymmetricOk => "symmetric_ok",
        PqcStatus.Unknown => "unknown",
        _ => "unknown"
    };
}

public sealed class BoabSystem
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public string? Description { get; set; }
    public Classification Classification { get; set; } = Classification.Official;
    public Criticality Criticality { get; set; } = Criticality.Standard;
    public bool IsSoci { get; set; }
    public int? ExpectedDataLifetimeYears { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class CryptoAsset
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public AssetType AssetType { get; set; }
    public string AlgorithmName { get; set; } = "";
    public string? AlgorithmOid { get; set; }
    public Primitive? Primitive { get; set; }
    public JsonObject ParameterSet { get; set; } = new();
    public PqcStatus PqcStatus { get; set; } = PqcStatus.Unknown;
    public bool QuantumVulnerable { get; set; }
    public string Name { get; set; } = "";
    public string? Description { get; set; }
    public Guid? SystemId { get; set; }
    public Classification? DataClassification { get; set; }
    public int? DataRetentionHorizonYear { get; set; }
    public MigrationDifficulty MigrationDifficulty { get; set; } = MigrationDifficulty.Medium;
    public MigrationStatus MigrationStatus { get; set; } = MigrationStatus.NotStarted;
    public TargetMilestone? TargetMilestone { get; set; }
    public List<string> Tags { get; set; } = new();
    public DateTimeOffset FirstSeenAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset LastSeenAt { get; set; } = DateTimeOffset.UtcNow;
    public string? Notes { get; set; }
}

public sealed class Finding
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ScanId { get; set; }
    public Guid? CryptoAssetId { get; set; }
    public SourceType SourceType { get; set; }
    public string SourceLocation { get; set; } = "";
    public JsonObject Evidence { get; set; } = new();
    public Confidence Confidence { get; set; } = Confidence.Medium;
    public FindingStatus Status { get; set; } = FindingStatus.New;
    public DateTimeOffset DiscoveredAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class Scan
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public ScanType ScanType { get; set; }
    public ScanStatus Status { get; set; } = ScanStatus.Queued;
    public string Target { get; set; } = "";
    public JsonObject Config { get; set; } = new();
    public DateTimeOffset StartedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? CompletedAt { get; set; }
    public List<Finding> Findings { get; set; } = new();
    public string? ErrorMessage { get; set; }
}

public sealed class RiskScore
{
    public int AlgorithmVulnerability { get; set; }
    public int DataSensitivity { get; set; }
    [JsonPropertyName("harvest_now_decrypt_later")]
    public int HndlExposure { get; set; }
    public int SystemCriticality { get; set; }
    public int MigrationDifficulty { get; set; }
    [JsonConverter(typeof(PriorityConverter))]
    public double Priority { get; set; }
    public int TriageTier { get; set; }
    public string RecommendedAction { get; set; } = "";
}

public sealed class PlanItem
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid CryptoAssetId { get; set; }
    public string AssetName { get; set; } = "";
    public string AlgorithmName { get; set; } = "";
    public int TriageTier { get; set; }
    [JsonConverter(typeof(PriorityConverter))]
    public double Priority { get; set; }
    public string TargetAction { get; set; } = "";
    [JsonConverter(typeof(PlanDateConverter))]
    public DateTimeOffset? TargetDate { get; set; }
    public string? Assignee { get; set; }
    public string? Notes { get; set; }
    public PlanItemStatus Status { get; set; } = PlanItemStatus.Pending;
}

public sealed class TransitionPlan
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public TargetMilestone Milestone { get; set; }
    public DateTimeOffset GeneratedAt { get; set; } = DateTimeOffset.UtcNow;
    public List<PlanItem> Items { get; set; } = new();
}

public sealed class VendorEntry
{
    public string Vendor { get; set; } = "";
    public string Product { get; set; } = "";
    public string PqcStatus { get; set; } = "unknown";
    public string? TargetDate { get; set; }
    public string? SourceUrl { get; set; }
    public string? SourceNote { get; set; }
    public DateTimeOffset? LastVerifiedAt { get; set; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<string>? MatchKeywords { get; set; }
}

public sealed class VendorRegistryFile
{
    public int SchemaVersion { get; set; } = 1;
    public List<VendorEntry> Entries { get; set; } = new();
}

public sealed class ScoringWeights
{
    public double AlgoVulnWeight { get; set; } = 0.30;
    public double HndlWeight { get; set; } = 0.30;
    public double DataSensWeight { get; set; } = 0.15;
    public double SysCritWeight { get; set; } = 0.15;
    public double MigDiffWeight { get; set; } = 0.10;

    public bool IsDefault =>
        AlgoVulnWeight == 0.30 &&
        HndlWeight == 0.30 &&
        DataSensWeight == 0.15 &&
        SysCritWeight == 0.15 &&
        MigDiffWeight == 0.10;

    public ScoringWeights Clone() => new()
    {
        AlgoVulnWeight = AlgoVulnWeight,
        HndlWeight = HndlWeight,
        DataSensWeight = DataSensWeight,
        SysCritWeight = SysCritWeight,
        MigDiffWeight = MigDiffWeight
    };

    public void Validate()
    {
        foreach (var (name, w) in new[]
        {
            ("scoring.algo_vuln_weight", AlgoVulnWeight),
            ("scoring.hndl_weight", HndlWeight),
            ("scoring.data_sens_weight", DataSensWeight),
            ("scoring.sys_crit_weight", SysCritWeight),
            ("scoring.mig_diff_weight", MigDiffWeight)
        })
        {
            if (double.IsNaN(w) || double.IsInfinity(w) || w < 0.0 || w > 1.0)
                throw new InvalidOperationException($"{name} must be a finite number between 0.0 and 1.0 (got {w.ToString("G", System.Globalization.CultureInfo.InvariantCulture)})");
        }
        double sum = AlgoVulnWeight + HndlWeight + DataSensWeight + SysCritWeight + MigDiffWeight;
        if (Math.Abs(sum - 1.0) > 0.001)
            throw new InvalidOperationException(
                $"scoring weights must sum to 1.0 (got {sum.ToString("F4", System.Globalization.CultureInfo.InvariantCulture)}); set all five atomically with `boab config set scoring.weights algo,hndl,data,sys,mig`");
    }

    public static ScoringWeights ParseCsv(string value)
    {
        var trimmed = value.Trim();
        if (trimmed.Equals("default", StringComparison.OrdinalIgnoreCase) || trimmed.Equals("reset", StringComparison.OrdinalIgnoreCase))
            return new ScoringWeights();
        var parts = trimmed.Split(',');
        if (parts.Length != 5)
            throw new InvalidOperationException($"scoring.weights expects 5 comma-separated numbers (algo,hndl,data,sys,mig) or 'default' (got {parts.Length} value(s))");
        string[] labels = ["scoring.algo_vuln_weight", "scoring.hndl_weight", "scoring.data_sens_weight", "scoring.sys_crit_weight", "scoring.mig_diff_weight"];
        double[] vals = new double[5];
        for (int i = 0; i < 5; i++)
        {
            if (!double.TryParse(parts[i].Trim(), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out vals[i]))
                throw new InvalidOperationException($"{labels[i]} must be a number between 0.0 and 1.0");
        }
        var cfg = new ScoringWeights
        {
            AlgoVulnWeight = vals[0],
            HndlWeight = vals[1],
            DataSensWeight = vals[2],
            SysCritWeight = vals[3],
            MigDiffWeight = vals[4]
        };
        cfg.Validate();
        return cfg;
    }

    public string FormatCsv() => string.Join(",",
        AlgoVulnWeight.ToString("G", System.Globalization.CultureInfo.InvariantCulture),
        HndlWeight.ToString("G", System.Globalization.CultureInfo.InvariantCulture),
        DataSensWeight.ToString("G", System.Globalization.CultureInfo.InvariantCulture),
        SysCritWeight.ToString("G", System.Globalization.CultureInfo.InvariantCulture),
        MigDiffWeight.ToString("G", System.Globalization.CultureInfo.InvariantCulture));
}

public sealed class BoabConfig
{
    public int SchemaVersion { get; set; } = 1;
    public string DefaultRateLimit { get; set; } = "1/second";
    public int TlsTimeoutSeconds { get; set; } = 10;
    public bool AirGapped { get; set; } = true;
    /// <summary>Probe every TLS scan for post-quantum key exchange, as --probe-pqc does.</summary>
    public bool ProbePqc { get; set; }
    public string DefaultFormat { get; set; } = "md";
    public ScoringWeights Scoring { get; set; } = new();
}
