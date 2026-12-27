using System.Text.Json.Nodes;
using Boab.Core;
using Boab.Models;

namespace Boab.Scanners;

/// <summary>
/// A key, algorithm setting or policy that lives in a named place on a host, in a keystore or in a KMS.
/// Builds the evidence layout the Rust edition uses for these kinds.
/// </summary>
internal sealed record HostAsset(string Kind, string Host, string Location, string Name, string Algorithm, string Status, string? Primitive, int? Bits, JsonObject Extra)
{
    public Finding ToFinding(Guid scanId, SourceType sourceType, Confidence confidence)
    {
        var parameters = new JsonObject { ["kind"] = Kind, ["host"] = Host, ["location"] = Location };
        if (Primitive is not null) parameters["primitive"] = Primitive;
        if (Bits is not null) parameters["key_size_bits"] = Bits;
        foreach (var (key, value) in Extra) parameters[key] = value?.DeepClone();
        parameters["asset_key"] = Dedup.HostCryptoDedupKey(Kind, Algorithm, parameters);
        return new Finding
        {
            ScanId = scanId,
            SourceType = sourceType,
            SourceLocation = $"{Host}:{Location}",
            Evidence = new JsonObject
            {
                ["kind"] = Kind,
                ["asset_name"] = Name,
                ["algorithm_name"] = Algorithm,
                ["pqc_status"] = Status,
                ["target"] = Location,
                ["parameter_set"] = parameters
            },
            Confidence = confidence
        };
    }

    public static JsonArray Strings(IEnumerable<string> values) => new(values.Select(v => (JsonNode?)v).ToArray());
}
