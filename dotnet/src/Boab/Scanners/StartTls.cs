using System.Buffers.Binary;
using System.Text;

namespace Boab.Scanners;

/// <summary>
/// Protocols that open in plain text and then turn to TLS: mail, directory and database servers.
/// Boab says just enough to ask for TLS and nothing more: it never logs in, and an answer other
/// than "go ahead" ends the connection.
/// </summary>
public static class StartTls
{
    /// <summary>Most plain text read before TLS, from a server that may never stop talking.</summary>
    private const int MaxReplyBytes = 16 * 1024;

    /// <summary>Name in results and error messages, prefixes, and usual ports.</summary>
    private static readonly (string Name, string[] Prefixes, int[] Ports)[] Protocols =
    [
        ("SMTP", ["smtp"], [25, 587]),
        ("IMAP", ["imap"], [143]),
        ("POP3", ["pop3"], [110]),
        ("FTP", ["ftp"], [21]),
        ("LDAP", ["ldap"], [389]),
        ("PostgreSQL", ["postgres", "postgresql"], [5432]),
        ("MySQL", ["mysql", "mariadb"], [3306])
    ];

    /// <summary>Prefixes for TLS from the first byte, and the port each one stands for.</summary>
    private static readonly Dictionary<string, int> Direct = new()
    {
        ["tls"] = 443, ["https"] = 443, ["ldaps"] = 636, ["imaps"] = 993, ["pop3s"] = 995, ["smtps"] = 465, ["ftps"] = 990
    };

    /// <summary>
    /// Work out `host:port`, and the protocol to speak before TLS, from a host, a `host:port` or a URL.
    /// A prefix such as `postgres://` names the protocol, and without one the usual port decides. An
    /// unknown prefix is left as it is.
    /// </summary>
    public static (string Address, string? Protocol) SplitTarget(string target)
    {
        var mark = target.IndexOf("://", StringComparison.Ordinal);
        var rest = mark < 0 ? target : target[(mark + 3)..];
        if (rest.IndexOfAny(['/', '?', '#']) is >= 0 and var end) rest = rest[..end];
        string WithPort(int port) => (rest.StartsWith('[') ? !rest.EndsWith(']') : rest.Contains(':')) ? rest : $"{rest}:{port}";
        if (mark < 0)
        {
            var address = WithPort(443);
            var known = int.TryParse(address[(address.LastIndexOf(':') + 1)..], out var port);
            return (address, known ? Protocols.FirstOrDefault(p => p.Ports.Contains(port)).Name : null);
        }
        var scheme = target[..mark].ToLowerInvariant();
        if (Direct.TryGetValue(scheme, out var direct)) return (WithPort(direct), null);
        var named = Protocols.FirstOrDefault(p => p.Prefixes.Contains(scheme));
        return named.Name is null ? (target, null) : (WithPort(named.Ports[0]), named.Name);
    }

    /// <summary>Ask the server to turn to TLS. On return the next byte belongs to TLS.</summary>
    public static async Task NegotiateAsync(string protocol, Stream stream, CancellationToken token)
    {
        bool agreed;
        try
        {
            agreed = await AskForTlsAsync(protocol, stream, token);
        }
        catch (EndOfStreamException)
        {
            throw new InvalidOperationException("connection closed");
        }
        if (!agreed) throw new InvalidOperationException("the server does not offer it");
    }

    private static async Task<bool> AskForTlsAsync(string protocol, Stream stream, CancellationToken token)
    {
        async Task Send(ReadOnlyMemory<byte> data) => await stream.WriteAsync(data, token);
        async Task<int> Ask(string command)
        {
            await Send(Encoding.ASCII.GetBytes(command));
            return (await NumberedReplyAsync(stream, token)).Code;
        }

        switch (protocol)
        {
            case "SMTP":
                {
                    Expect((await NumberedReplyAsync(stream, token)).Code == 220);
                    await Send("EHLO boab.invalid\r\n"u8.ToArray());
                    var (code, lines) = await NumberedReplyAsync(stream, token);
                    return code == 250 && lines.Any(l => l.Length > 4 && l[4..] == "STARTTLS") && await Ask("STARTTLS\r\n") == 220;
                }
            case "FTP":
                Expect((await NumberedReplyAsync(stream, token)).Code == 220);
                return await Ask("AUTH TLS\r\n") == 234;
            case "IMAP":
                Expect((await LineAsync(stream, token)).StartsWith("* OK", StringComparison.Ordinal));
                await Send("a1 STARTTLS\r\n"u8.ToArray());
                while (true)
                {
                    var line = await LineAsync(stream, token);
                    if (line.StartsWith("A1 ", StringComparison.Ordinal)) return line[3..].StartsWith("OK", StringComparison.Ordinal);
                }
            case "POP3":
                Expect((await LineAsync(stream, token)).StartsWith("+OK", StringComparison.Ordinal));
                await Send("STLS\r\n"u8.ToArray());
                return (await LineAsync(stream, token)).StartsWith("+OK", StringComparison.Ordinal);
            case "LDAP":
                // ExtendedRequest for StartTLS (RFC 4511, section 4.14).
                await Send((byte[])[0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16, .. "1.3.6.1.4.1.1466.20037"u8]);
                return LdapResult(await LdapMessageAsync(stream, token)) == 0;
            case "PostgreSQL":
                {
                    // SSLRequest: length 8, then the code 1234.5679.
                    await Send((byte[])[0, 0, 0, 8, 4, 210, 22, 47]);
                    var answer = (await BytesAsync(stream, 1, token))[0];
                    Expect(answer is (byte)'S' or (byte)'N');
                    return answer == (byte)'S';
                }
            case "MySQL":
                {
                    var header = await BytesAsync(stream, 4, token);
                    var length = BinaryPrimitives.ReadUInt16LittleEndian(header);
                    Expect(header[2] == 0 && length <= MaxReplyBytes);
                    if ((MySqlCapabilities(await BytesAsync(stream, length, token)) & 0x0800) == 0) return false;
                    // SSLRequest: protocol 4.1, TLS and secure authentication, 16 MiB packets, UTF-8,
                    // then 23 unused bytes.
                    await Send((byte[])[32, 0, 0, 1, 0x00, 0x8a, 0, 0, 0, 0, 0, 1, 33, .. new byte[23]]);
                    return true;
                }
            default:
                throw new ArgumentOutOfRangeException(nameof(protocol));
        }
    }

    private static void Expect(bool condition)
    {
        if (!condition) throw new InvalidOperationException("unexpected reply");
    }

    private static async Task<byte[]> BytesAsync(Stream stream, int count, CancellationToken token)
    {
        var data = new byte[count];
        await stream.ReadExactlyAsync(data, token);
        return data;
    }

    /// <summary>One line in upper case, read a byte at a time so that no TLS byte is lost.</summary>
    private static async Task<string> LineAsync(Stream stream, CancellationToken token)
    {
        var line = new List<byte>();
        while ((await BytesAsync(stream, 1, token))[0] is var next && next != '\n')
        {
            line.Add(next);
            Expect(line.Count <= MaxReplyBytes);
        }
        return Encoding.UTF8.GetString([.. line]).TrimEnd().ToUpperInvariant();
    }

    /// <summary>A reply of SMTP or FTP: `220-` starts a longer one, which `220 ` ends.</summary>
    private static async Task<(int Code, List<string> Lines)> NumberedReplyAsync(Stream stream, CancellationToken token)
    {
        var lines = new List<string>();
        while (true)
        {
            var line = await LineAsync(stream, token);
            var numbered = line.Length >= 3 && line.Take(3).All(char.IsAsciiDigit);
            Expect(numbered || lines.Count > 0);
            lines.Add(line);
            if (numbered && (line.Length == 3 || line[3] == ' ')) return (int.Parse(line[..3]), lines);
            Expect(lines.Sum(l => l.Length + 1) <= MaxReplyBytes);
        }
    }

    private static async Task<byte[]> LdapMessageAsync(Stream stream, CancellationToken token)
    {
        var header = await BytesAsync(stream, 2, token);
        Expect(header[0] == 0x30 && header[1] is <= 0x7f or (>= 0x81 and <= 0x84));
        long length = header[1];
        if (length > 0x7f)
        {
            var parts = await BytesAsync(stream, header[1] & 0x7f, token);
            length = parts.Aggregate(0L, (n, b) => (n << 8) | b);
        }
        Expect(length <= MaxReplyBytes);
        return await BytesAsync(stream, (int)length, token);
    }

    /// <summary>
    /// Result code of an ExtendedResponse: message ID, then `[APPLICATION 24]` holding the code as
    /// its first value.
    /// </summary>
    private static int LdapResult(byte[] message)
    {
        Expect(message.Length > 2 && message[0] == 0x02);
        var at = 2 + message[1];
        Expect(message.Length > at + 1 && message[at] == 0x78);
        at += 2 + (message[at + 1] < 0x80 ? 0 : message[at + 1] & 0x7f);
        Expect(message.Length > at + 2 && message[at] == 0x0a && message[at + 1] == 0x01);
        return message[at + 2];
    }

    /// <summary>
    /// Lower capability flags of a version 10 handshake: the version text, then a connection ID (4),
    /// part of the challenge (8) and a filler (1) come first.
    /// </summary>
    private static int MySqlCapabilities(byte[] greeting)
    {
        Expect(greeting.Length > 0 && greeting[0] == 10);
        var versionEnd = Array.IndexOf(greeting, (byte)0);
        Expect(versionEnd >= 0 && greeting.Length >= versionEnd + 16);
        return BinaryPrimitives.ReadUInt16LittleEndian(greeting.AsSpan(versionEnd + 14));
    }
}
