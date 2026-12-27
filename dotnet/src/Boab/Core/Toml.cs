using System.Globalization;
using System.Text;

namespace Boab.Core;

/// <summary>
/// Small TOML reader for scan target manifests, so the edition needs no dependencies. Tables are
/// dictionaries, arrays are lists, and scalars are string, long, double or bool. Dates are kept as text.
/// Anything it cannot read is an error with a line number, never skipped.
/// </summary>
internal sealed class Toml
{
    private readonly string _text;
    private int _at;

    private Toml(string text) => _text = text;

    public static Dictionary<string, object> Parse(string text) => new Toml(text).Document();

    private static readonly HashSet<string> Shown = [];

    /// <summary>
    /// Warn about keys Boab does not use. A misspelt setting is otherwise dropped without a word, and the
    /// scan covers less than its author thinks. Each warning is shown once.
    /// </summary>
    /// <param name="place">Where the table is, e.g. ` in [scanner]`.</param>
    public static void WarnIgnored(string path, Dictionary<string, object> table, string place, IReadOnlyCollection<string> known)
    {
        foreach (var key in table.Keys.Where(k => !known.Contains(k)).Order(StringComparer.Ordinal))
        {
            var message = $"warning: {path}: ignored key `{Quote(key)[1..^1]}`{place} (expected {string.Join(", ", known)})";
            if (Shown.Add(message)) Console.Error.WriteLine(message);
        }
    }

    /// <summary>A basic string literal.</summary>
    public static string Quote(string value)
    {
        var sb = new StringBuilder("\"");
        foreach (var c in value)
        {
            sb.Append(c switch
            {
                '"' => "\\\"",
                '\\' => "\\\\",
                '\n' => "\\n",
                '\r' => "\\r",
                '\t' => "\\t",
                < ' ' or '\u007f' => $"\\u{(int)c:X4}",
                _ => c.ToString()
            });
        }
        return sb.Append('"').ToString();
    }

    private Exception Error(string message) =>
        new InvalidOperationException($"line {_text.AsSpan(0, Math.Min(_at, _text.Length)).Count('\n') + 1}: {message}");

    private char Peek(int ahead = 0) => _at + ahead < _text.Length ? _text[_at + ahead] : '\0';
    private bool AtEnd => _at >= _text.Length;

    private void SkipBlanks()
    {
        while (Peek() is ' ' or '\t') _at++;
    }

    private void SkipComment()
    {
        if (Peek() == '#') while (!AtEnd && Peek() != '\n') _at++;
    }

    /// <summary>Skip blanks, comments and line breaks.</summary>
    private void SkipLines()
    {
        while (true)
        {
            SkipBlanks();
            SkipComment();
            if (Peek() == '\r' && Peek(1) == '\n') _at += 2;
            else if (Peek() == '\n') _at++;
            else return;
        }
    }

    private void EndLine()
    {
        SkipBlanks();
        SkipComment();
        if (AtEnd || Peek() == '\n' || (Peek() == '\r' && Peek(1) == '\n')) return;
        throw Error($"unexpected '{Peek()}' after a value or header");
    }

    private void Expect(char c)
    {
        if (Peek() != c || AtEnd) throw Error($"expected '{c}'");
        _at++;
    }

    private Dictionary<string, object> Document()
    {
        if (_text.StartsWith('\uFEFF')) _at = 1;
        var root = new Dictionary<string, object>(StringComparer.Ordinal);
        var defined = new HashSet<object>(ReferenceEqualityComparer.Instance);
        var current = root;
        for (SkipLines(); !AtEnd; SkipLines())
        {
            if (Peek() != '[')
            {
                Assign(current);
                EndLine();
                continue;
            }
            var array = Peek(1) == '[';
            _at += array ? 2 : 1;
            var path = KeyPath();
            Expect(']');
            if (array) Expect(']');
            EndLine();
            var parent = Descend(root, path[..^1]);
            var name = path[^1];
            var table = new Dictionary<string, object>(StringComparer.Ordinal);
            if (array)
            {
                if (!parent.TryGetValue(name, out var existing)) parent[name] = existing = new List<object>();
                if (existing is not List<object> list || (list.Count > 0 && list[^1] is not Dictionary<string, object>)) throw Error($"'{name}' is not an array of tables");
                list.Add(table);
            }
            else if (parent.TryGetValue(name, out var existing))
            {
                // A table may be opened after its children, but only once.
                table = existing as Dictionary<string, object> ?? throw Error($"'{name}' is already defined");
                if (!defined.Add(table)) throw Error($"table '{name}' is defined twice");
            }
            else
            {
                parent[name] = table;
                defined.Add(table);
            }
            current = table;
        }
        return root;
    }

    private Dictionary<string, object> Descend(Dictionary<string, object> table, List<string> path)
    {
        foreach (var name in path)
        {
            if (!table.TryGetValue(name, out var next)) table[name] = next = new Dictionary<string, object>(StringComparer.Ordinal);
            table = next switch
            {
                Dictionary<string, object> t => t,
                List<object> { Count: > 0 } list when list[^1] is Dictionary<string, object> last => last,
                _ => throw Error($"'{name}' is not a table")
            };
        }
        return table;
    }

    private void Assign(Dictionary<string, object> table)
    {
        var path = KeyPath();
        Expect('=');
        SkipBlanks();
        var target = Descend(table, path[..^1]);
        if (!target.TryAdd(path[^1], Value())) throw Error($"duplicate key '{path[^1]}'");
    }

    private List<string> KeyPath()
    {
        var path = new List<string>();
        while (true)
        {
            SkipBlanks();
            if (Peek() == '"') path.Add(BasicString());
            else if (Peek() == '\'') path.Add(LiteralString());
            else
            {
                var start = _at;
                while (char.IsAsciiLetterOrDigit(Peek()) || Peek() is '_' or '-') _at++;
                if (_at == start) throw Error("expected a key");
                path.Add(_text[start.._at]);
            }
            SkipBlanks();
            if (Peek() != '.') return path;
            _at++;
        }
    }

    private object Value()
    {
        switch (Peek())
        {
            case '"': return At("\"\"\"") ? MultiLine("\"\"\"") : BasicString();
            case '\'': return At("'''") ? MultiLine("'''") : LiteralString();
            case '[': return Array();
            case '{': return InlineTable();
        }
        var start = _at;
        while (!AtEnd && Peek() is not (',' or ']' or '}' or '#' or '\n' or '\r')) _at++;
        var token = _text[start.._at].TrimEnd(' ', '\t');
        if (token.Length == 0) throw Error("expected a value");
        if (token is "true") return true;
        if (token is "false") return false;
        var number = token.Replace("_", "");
        if (long.TryParse(number, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var integer)) return integer;
        if (double.TryParse(number, NumberStyles.Float, CultureInfo.InvariantCulture, out var real)) return real;
        if (char.IsAsciiDigit(token[0]) && DateTimeOffset.TryParse(token, CultureInfo.InvariantCulture, out _)) return token;
        throw Error($"invalid value '{token}' (text needs quotes)");
    }

    private bool At(string text) => string.CompareOrdinal(_text, _at, text, 0, text.Length) == 0;

    private List<object> Array()
    {
        Expect('[');
        var items = new List<object>();
        while (true)
        {
            SkipLines();
            if (Peek() == ']') break;
            items.Add(Value());
            SkipLines();
            if (Peek() == ',') _at++;
            else if (Peek() != ']') throw Error("expected ',' or ']' in an array");
        }
        _at++;
        return items;
    }

    private Dictionary<string, object> InlineTable()
    {
        Expect('{');
        var table = new Dictionary<string, object>(StringComparer.Ordinal);
        SkipLines();
        while (Peek() != '}')
        {
            Assign(table);
            SkipLines();
            if (Peek() == ',') { _at++; SkipLines(); }
            else if (Peek() != '}') throw Error("expected ',' or '}' in an inline table");
        }
        _at++;
        return table;
    }

    private string LiteralString()
    {
        Expect('\'');
        var start = _at;
        while (!AtEnd && Peek() is not ('\'' or '\n')) _at++;
        Expect('\'');
        return _text[start..(_at - 1)];
    }

    private string BasicString()
    {
        Expect('"');
        var sb = new StringBuilder();
        while (Peek() != '"')
        {
            if (AtEnd || Peek() == '\n') throw Error("unterminated string");
            if (Peek() == '\\') Escape(sb);
            else sb.Append(_text[_at++]);
        }
        _at++;
        return sb.ToString();
    }

    private string MultiLine(string quotes)
    {
        _at += 3;
        // A line break straight after the opening quotes is not part of the string.
        if (Peek() == '\r' && Peek(1) == '\n') _at += 2;
        else if (Peek() == '\n') _at++;
        var sb = new StringBuilder();
        while (!At(quotes))
        {
            if (AtEnd) throw Error("unterminated string");
            if (quotes[0] == '"' && Peek() == '\\')
            {
                var next = _at + 1;
                while (next < _text.Length && _text[next] is ' ' or '\t' or '\r') next++;
                if (next < _text.Length && _text[next] == '\n')
                {
                    // A trailing backslash joins the next line.
                    while (next < _text.Length && char.IsWhiteSpace(_text[next])) next++;
                    _at = next;
                }
                else Escape(sb);
            }
            else sb.Append(_text[_at++]);
        }
        _at += 3;
        // Up to two quotes may sit directly before the closing ones.
        for (var i = 0; i < 2 && Peek() == quotes[0]; i++, _at++) sb.Append(quotes[0]);
        return sb.ToString();
    }

    private void Escape(StringBuilder sb)
    {
        _at++;
        var c = Peek();
        _at++;
        switch (c)
        {
            case 'b': sb.Append('\b'); break;
            case 't': sb.Append('\t'); break;
            case 'n': sb.Append('\n'); break;
            case 'f': sb.Append('\f'); break;
            case 'r': sb.Append('\r'); break;
            case 'e': sb.Append('\u001b'); break;
            case '"' or '\\': sb.Append(c); break;
            case 'u' or 'U' or 'x':
            {
                var length = c == 'u' ? 4 : c == 'U' ? 8 : 2;
                if (_at + length > _text.Length || !int.TryParse(_text.AsSpan(_at, length), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var code) || !Rune.IsValid(code))
                    throw Error("invalid unicode escape");
                sb.Append(new Rune(code).ToString());
                _at += length;
                break;
            }
            default: throw Error("invalid escape in a string");
        }
    }
}
