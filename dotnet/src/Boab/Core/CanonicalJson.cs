using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Boab.Models;

namespace Boab.Core;

/// <summary>
/// JSON written byte for byte as the Rust edition writes it. Snapshot digests cover these bytes, so any
/// edition can verify a snapshot another one saved.
/// </summary>
public static class CanonicalJson
{
    /// <summary>One line without spaces, as covered by digests.</summary>
    public static string Compact(JsonNode? node)
    {
        var sb = new StringBuilder();
        Write(sb, node, -1);
        return sb.ToString();
    }

    /// <summary>Two-space indentation, as saved in files.</summary>
    public static string Pretty(JsonNode? node)
    {
        var sb = new StringBuilder();
        Write(sb, node, 0);
        return sb.ToString();
    }

    /// <summary>
    /// Any model as its workspace file text. Teams keep `.boab` in Git and mix editions, so saving a file must
    /// change only the lines that changed.
    /// </summary>
    public static string Of<T>(T value) => Pretty(JsonSerializer.SerializeToNode(value, BoabJson.Options));

    /// <summary>A 32-bit score such as `6.3` or `7.0`, always with a decimal point.</summary>
    public static JsonNode Score(double value)
    {
        var text = ((float)value).ToString("R", CultureInfo.InvariantCulture);
        return JsonNode.Parse(text.Contains('.') ? text : text + ".0")!;
    }

    /// <summary>A number to so many places, with exact halves going to the even digit as Rust prints them.</summary>
    public static string Fixed(double value, int places = 1) =>
        Math.Round((decimal)(double)(float)value, places, MidpointRounding.ToEven).ToString("F" + places, CultureInfo.InvariantCulture);

    /// <summary>RFC 3339 in UTC, with a fraction only when there is one.</summary>
    public static string Time(DateTimeOffset at) => at.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'", CultureInfo.InvariantCulture);

    /// <param name="indent">Current depth, or -1 for no white space at all.</param>
    private static void Write(StringBuilder sb, JsonNode? node, int indent)
    {
        var inner = indent < 0 ? -1 : indent + 1;
        void Line(int depth)
        {
            if (depth >= 0) sb.Append('\n').Append(' ', depth * 2);
        }
        switch (node)
        {
            case null:
                sb.Append("null");
                break;
            case JsonObject { Count: 0 }:
                sb.Append("{}");
                break;
            case JsonArray { Count: 0 }:
                sb.Append("[]");
                break;
            case JsonObject map:
            {
                var separator = '{';
                foreach (var (key, value) in map)
                {
                    sb.Append(separator);
                    Line(inner);
                    WriteString(sb, key);
                    sb.Append(indent < 0 ? ":" : ": ");
                    Write(sb, value, inner);
                    separator = ',';
                }
                Line(indent);
                sb.Append('}');
                break;
            }
            case JsonArray list:
            {
                var separator = '[';
                foreach (var value in list)
                {
                    sb.Append(separator);
                    Line(inner);
                    Write(sb, value, inner);
                    separator = ',';
                }
                Line(indent);
                sb.Append(']');
                break;
            }
            default:
                if (node.GetValueKind() == JsonValueKind.String) WriteString(sb, node.GetValue<string>());
                else sb.Append(node.ToJsonString());
                break;
        }
    }

    private static void WriteString(StringBuilder sb, string value)
    {
        sb.Append('"');
        foreach (var c in value)
        {
            _ = c switch
            {
                '"' => sb.Append("\\\""),
                '\\' => sb.Append("\\\\"),
                '\n' => sb.Append("\\n"),
                '\r' => sb.Append("\\r"),
                '\t' => sb.Append("\\t"),
                '\b' => sb.Append("\\b"),
                '\f' => sb.Append("\\f"),
                < ' ' => sb.Append(CultureInfo.InvariantCulture, $"\\u{(int)c:x4}"),
                _ => sb.Append(c)
            };
        }
        sb.Append('"');
    }
}
