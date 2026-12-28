using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Boab.Scanners;

/// <summary>
/// PKCS#12 keystore reader (RFC 7292, and PBMAC1 from RFC 9579). Port of `src/scanners/pkcs12.rs`.
/// Lists the certificates and the alias of each key. A private or secret key is told apart by its bag
/// and its labels, so its encrypted bytes are never decrypted. Only the parts that hold certificates
/// are, because most tools encrypt those too.
/// </summary>
public sealed class Pkcs12Store
{
    public const string Unreadable = "not a readable PKCS#12 store (wrong or missing password, or damaged file)";
    public const string Unsupported = "PKCS#12 store uses encryption that Boab cannot read; convert it with a current OpenSSL or keytool";

    // Nested structures and key derivation rounds that a real store stays within.
    private const int MaxDepth = 32;
    private const uint MaxIterations = 1_000_000;

    /// <param name="Chain">Positions in <see cref="Certificates"/>, the entry's own first.</param>
    public sealed record Entry(string Alias, string Type, List<int> Chain);

    /// <summary>Null when the store has no integrity check. One that fails is an error.</summary>
    public bool? IntegrityVerified { get; private set; }
    /// <summary>Every certificate in the store, in file order.</summary>
    public List<byte[]> Certificates { get; private set; } = [];
    /// <summary>Sorted by alias.</summary>
    public List<Entry> Entries { get; private set; } = [];

    /// <exception cref="InvalidDataException">With <see cref="Unreadable"/> or <see cref="Unsupported"/>.</exception>
    public static Pkcs12Store Parse(byte[] bytes, string? password)
    {
        try { return Read(bytes, password ?? ""); }
        catch (InvalidDataException) when (string.IsNullOrEmpty(password))
        {
            // An empty password can also be written as no password at all.
            try { return Read(bytes, null); }
            catch (InvalidDataException) { }
            throw;
        }
    }

    // --- BER ---------------------------------------------------------------------------------

    private const byte Sequence = 0x30, Set = 0x31, Oid = 0x06, Integer = 0x02, OctetString = 0x04, BmpString = 0x1e, Context0 = 0xa0;

    private static InvalidDataException Bad() => new(Unreadable);
    private static InvalidDataException Unknown() => new(Unsupported);

    /// <summary>One element. Some tools write indefinite lengths, which end with two zero bytes.</summary>
    private static (byte Tag, ReadOnlyMemory<byte> Body, ReadOnlyMemory<byte> After) Element(ReadOnlyMemory<byte> data, int depth = MaxDepth)
    {
        var b = data.Span;
        if (b.Length < 2 || (b[0] & 0x1f) == 0x1f) throw Bad();
        if (b[1] == 0x80)
        {
            if (depth == 0 || (b[0] & 0x20) == 0) throw Bad();
            var rest = data[2..];
            while (!(rest.Length >= 2 && rest.Span[0] == 0 && rest.Span[1] == 0)) rest = Element(rest, depth - 1).After;
            return (b[0], data[2..(data.Length - rest.Length)], rest[2..]);
        }
        var start = 2;
        long length = b[1];
        if (length > 0x7f)
        {
            var count = b[1] & 0x7f;
            if (count > 4 || b.Length < 2 + count) throw Bad();
            length = 0;
            foreach (var digit in b.Slice(2, count)) length = (length << 8) | digit;
            start += count;
        }
        if (start + length > b.Length) throw Bad();
        var end = (int)(start + length);
        return (b[0], data[start..end], data[end..]);
    }

    /// <summary>Contents of the next element, which must have this tag.</summary>
    private static ReadOnlyMemory<byte> Take(ref ReadOnlyMemory<byte> data, byte tag)
    {
        var (found, body, rest) = Element(data);
        if (found != tag) throw Bad();
        data = rest;
        return body;
    }

    private static ReadOnlyMemory<byte> First(ReadOnlyMemory<byte> data, byte tag) => Take(ref data, tag);

    /// <summary>Contents of an octet string, which can be written in pieces. Its tag may be replaced by [0].</summary>
    private static byte[] Octets(ReadOnlyMemory<byte> data, int depth = MaxDepth)
    {
        var (tag, body, _) = Element(data);
        if ((tag & 0x20) == 0) return body.ToArray();
        var pieces = new MemoryStream();
        while (!body.IsEmpty)
        {
            var (inner, _, rest) = Element(body);
            if (depth == 0 || (inner & ~0x20) != OctetString) throw Bad();
            pieces.Write(Octets(body, depth - 1));
            body = rest;
        }
        return pieces.ToArray();
    }

    private static uint Number(ref ReadOnlyMemory<byte> data)
    {
        var digits = Take(ref data, Integer).Span;
        if (digits.IsEmpty || digits.Length > 5 || (digits[0] & 0x80) != 0) throw Bad();
        ulong value = 0;
        foreach (var digit in digits) value = (value << 8) | digit;
        return value <= uint.MaxValue ? (uint)value : throw Bad();
    }

    private static string Name(ref ReadOnlyMemory<byte> data) => Convert.ToHexString(Take(ref data, Oid).Span);

    // --- Object identifiers, without tag and length --------------------------------------------

    private const string Pkcs7Data = "2A864886F70D010701", Pkcs7Encrypted = "2A864886F70D010706";
    private const string Pbes2 = "2A864886F70D01050D", Pbkdf2 = "2A864886F70D01050C", Pbmac1 = "2A864886F70D01050E";
    /// <summary>Password-based encryption with SHA-1; the last byte names the cipher.</summary>
    private const string PbeSha1 = "2A864886F70D010C01";
    private const string Bag = "2A864886F70D010C0A01", X509 = "2A864886F70D01091601";
    private const string FriendlyName = "2A864886F70D010914", LocalKeyId = "2A864886F70D010915";
    /// <summary>Java marks the certificates it trusts with this.</summary>
    private const string TrustedKeyUsage = "6086480186F966ADCA7B0101";
    private const string DesEde3Cbc = "2A864886F70D0307";

    private static HashAlgorithmName FromDigest(string oid) => oid switch
    {
        "2B0E03021A" => HashAlgorithmName.SHA1,
        "608648016503040201" => HashAlgorithmName.SHA256,
        "608648016503040202" => HashAlgorithmName.SHA384,
        "608648016503040203" => HashAlgorithmName.SHA512,
        _ => throw Unknown()
    };

    private static HashAlgorithmName FromHmac(string oid) => oid switch
    {
        "2A864886F70D0207" => HashAlgorithmName.SHA1,
        "2A864886F70D0209" => HashAlgorithmName.SHA256,
        "2A864886F70D020A" => HashAlgorithmName.SHA384,
        "2A864886F70D020B" => HashAlgorithmName.SHA512,
        _ => throw Unknown()
    };

    // --- Keys and ciphers ----------------------------------------------------------------------

    /// <summary>The key derivation of PKCS#12 itself (RFC 7292, B.2).</summary>
    private static byte[] Pkcs12Kdf(HashAlgorithmName hash, string? password, ReadOnlySpan<byte> salt, uint rounds, byte purpose, int size)
    {
        var block = hash == HashAlgorithmName.SHA384 || hash == HashAlgorithmName.SHA512 ? 128 : 64;
        // Big-endian UTF-16 with a terminator (RFC 7292, B.1).
        var secret = password is null ? [] : Encoding.BigEndianUnicode.GetBytes(password + "\0");
        byte[] Fill(ReadOnlySpan<byte> data)
        {
            var filled = new byte[(data.Length + block - 1) / block * block];
            for (var i = 0; i < filled.Length; i++) filled[i] = data[i % data.Length];
            return filled;
        }
        byte[] input = [.. Fill(salt), .. Fill(secret)];
        var key = new List<byte>();
        while (key.Count < size)
        {
            byte[] digest = [.. Enumerable.Repeat(purpose, block), .. input];
            for (var i = 0; i < rounds; i++) digest = CryptographicOperations.HashData(hash, digest);
            key.AddRange(digest);
            // Each block of the input becomes itself plus the hash plus one.
            for (var start = 0; start < input.Length; start += block)
            {
                var carry = 1;
                for (var i = block - 1; i >= 0; i--)
                {
                    carry += input[start + i] + digest[i % digest.Length];
                    input[start + i] = (byte)carry;
                    carry >>= 8;
                }
            }
        }
        return [.. key.Take(size)];
    }

    /// <summary>Salt and rounds, within what is reasonable.</summary>
    private static (ReadOnlyMemory<byte> Salt, uint Rounds) SaltAndRounds(ref ReadOnlyMemory<byte> data)
    {
        var salt = Take(ref data, OctetString);
        var rounds = Number(ref data);
        return rounds is >= 1 and <= MaxIterations ? (salt, rounds) : throw Unknown();
    }

    /// <summary>PBKDF2 settings: salt, rounds, an optional key length, then the hash.</summary>
    private static byte[] Pbkdf2Key(ReadOnlyMemory<byte> algorithm, string? password, int? size)
    {
        if (Name(ref algorithm) != Pbkdf2) throw Unknown();
        var data = Take(ref algorithm, Sequence);
        var (salt, rounds) = SaltAndRounds(ref data);
        long? stated = !data.IsEmpty && data.Span[0] == Integer ? Number(ref data) : null;
        var hash = HashAlgorithmName.SHA1;
        if (!data.IsEmpty)
        {
            var function = Take(ref data, Sequence);
            hash = FromHmac(Name(ref function));
        }
        var length = size ?? stated;
        if (length is not (>= 1 and <= 64)) throw Bad();
        return Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password ?? ""), salt.Span, (int)rounds, hash, (int)length);
    }

    private static byte[] Cbc(SymmetricAlgorithm cipher, byte[] key, ReadOnlySpan<byte> iv, byte[] data)
    {
        using (cipher)
        {
            try
            {
                if (cipher is RC2 rc2) (rc2.KeySize, rc2.EffectiveKeySize) = (key.Length * 8, key.Length * 8);
                cipher.Key = cipher is TripleDES && key.Length == 16 ? [.. key, .. key[..8]] : key;
                return cipher.DecryptCbc(data, iv, PaddingMode.PKCS7);
            }
            catch (Exception ex) when (ex is CryptographicException or ArgumentException) { throw Bad(); }
        }
    }

    private static byte[] Decrypt(ReadOnlyMemory<byte> algorithm, byte[] data, string? password)
    {
        var oid = Name(ref algorithm);
        if (oid == Pbes2)
        {
            var settings = Take(ref algorithm, Sequence);
            var kdf = Take(ref settings, Sequence);
            var cipher = Take(ref settings, Sequence);
            var name = Name(ref cipher);
            var vector = Take(ref cipher, OctetString);
            if (name == DesEde3Cbc) return Cbc(TripleDES.Create(), Pbkdf2Key(kdf, password, 24), vector.Span, data);
            var size = name switch
            {
                "608648016503040102" => 16,
                "608648016503040116" => 24,
                "60864801650304012A" => 32,
                _ => throw Unknown()
            };
            return Cbc(Aes.Create(), Pbkdf2Key(kdf, password, size), vector.Span, data);
        }
        // 3DES with three or two keys, then RC2 with 128 or 40 bits.
        var length = !oid.StartsWith(PbeSha1, StringComparison.Ordinal) ? throw Unknown() : oid[PbeSha1.Length..] switch
        {
            "03" => 24,
            "04" or "05" => 16,
            "06" => 5,
            _ => throw Unknown()
        };
        var parameters = Take(ref algorithm, Sequence);
        var (salt, rounds) = SaltAndRounds(ref parameters);
        var key = Pkcs12Kdf(HashAlgorithmName.SHA1, password, salt.Span, rounds, 1, length);
        var iv = Pkcs12Kdf(HashAlgorithmName.SHA1, password, salt.Span, rounds, 2, 8);
        return Cbc(oid.EndsWith("03", StringComparison.Ordinal) || oid.EndsWith("04", StringComparison.Ordinal) ? TripleDES.Create() : RC2.Create(), key, iv, data);
    }

    private static void VerifyIntegrity(ReadOnlyMemory<byte> data, byte[] safe, string? password)
    {
        var info = Take(ref data, Sequence);
        var algorithm = Take(ref info, Sequence);
        var expected = Take(ref info, OctetString);
        var oid = Name(ref algorithm);
        HashAlgorithmName hash;
        byte[] key;
        if (oid == Pbmac1)
        {
            var settings = Take(ref algorithm, Sequence);
            var kdf = Take(ref settings, Sequence);
            var function = Take(ref settings, Sequence);
            hash = FromHmac(Name(ref function));
            key = Pbkdf2Key(kdf, password, null);
        }
        else
        {
            hash = FromDigest(oid);
            var salt = Take(ref data, OctetString);
            var rounds = data.IsEmpty ? 1 : Number(ref data);
            if (rounds is not (>= 1 and <= MaxIterations)) throw Unknown();
            key = Pkcs12Kdf(hash, password, salt.Span, rounds, 3, CryptographicOperations.HashData(hash, []).Length);
        }
        if (!CryptographicOperations.FixedTimeEquals(CryptographicOperations.HmacData(hash, key, safe), expected.Span)) throw Bad();
    }

    // --- Contents ------------------------------------------------------------------------------

    private sealed record Labels(string? Name = null, string? KeyId = null, bool Trusted = false);

    private sealed class Bags
    {
        public readonly List<(byte[] Der, Labels Labels)> Certificates = [];
        // By their labels alone.
        public readonly List<Labels> PrivateKeys = [], SecretKeys = [];
    }

    private static Labels ReadLabels(ReadOnlyMemory<byte> attributes)
    {
        var labels = new Labels();
        while (!attributes.IsEmpty)
        {
            var attribute = Take(ref attributes, Sequence);
            var oid = Name(ref attribute);
            var values = Take(ref attribute, Set);
            labels = oid switch
            {
                FriendlyName => labels with { Name = Utf16(First(values, BmpString).Span) },
                LocalKeyId => labels with { KeyId = Convert.ToHexString(First(values, OctetString).Span).ToLowerInvariant() },
                TrustedKeyUsage => labels with { Trusted = true },
                _ => labels
            };
        }
        return labels;
    }

    private static string Utf16(ReadOnlySpan<byte> data) => Encoding.BigEndianUnicode.GetString(data[..(data.Length / 2 * 2)]);

    private static void ReadBags(ReadOnlyMemory<byte> data, Bags bags, int depth = MaxDepth)
    {
        var contents = First(data, Sequence);
        while (!contents.IsEmpty)
        {
            var bag = Take(ref contents, Sequence);
            var oid = Name(ref bag);
            var value = Take(ref bag, Context0);
            var labels = bag.IsEmpty ? new Labels() : ReadLabels(Take(ref bag, Set));
            switch (oid.StartsWith(Bag, StringComparison.Ordinal) ? oid[Bag.Length..] : "")
            {
                case "01" or "02": // A key in plain text or encrypted. Its value is not looked at.
                    bags.PrivateKeys.Add(labels);
                    break;
                case "03":
                    var certificate = Take(ref value, Sequence);
                    if (Name(ref certificate) == X509) bags.Certificates.Add((Octets(Take(ref certificate, Context0)), labels));
                    break;
                case "05":
                    bags.SecretKeys.Add(labels);
                    break;
                case "06" when depth > 0:
                    ReadBags(value, bags, depth - 1);
                    break;
            }
        }
    }

    private static Pkcs12Store Read(ReadOnlyMemory<byte> data, string? password)
    {
        var pfx = Take(ref data, Sequence);
        Number(ref pfx);
        var info = Take(ref pfx, Sequence);
        // Anything else is signed with a certificate instead of protected with a password.
        if (Name(ref info) != Pkcs7Data) throw Unknown();
        var safe = Octets(Take(ref info, Context0));
        var store = new Pkcs12Store();
        if (!pfx.IsEmpty)
        {
            VerifyIntegrity(Take(ref pfx, Sequence), safe, password);
            store.IntegrityVerified = true;
        }

        var bags = new Bags();
        var parts = First(safe, Sequence);
        while (!parts.IsEmpty)
        {
            var part = Take(ref parts, Sequence);
            var kind = Name(ref part);
            var content = Take(ref part, Context0);
            if (kind == Pkcs7Data) ReadBags(Octets(content), bags);
            else if (kind == Pkcs7Encrypted)
            {
                var encrypted = Take(ref content, Sequence);
                Number(ref encrypted);
                var details = Take(ref encrypted, Sequence);
                Name(ref details);
                var algorithm = Take(ref details, Sequence);
                ReadBags(Decrypt(algorithm, Octets(details), password), bags);
            }
            else throw Unknown();
        }
        store.Certificates = [.. bags.Certificates.Select(c => c.Der)];
        store.Entries = Join(bags);
        return store;
    }

    /// <summary>
    /// Join each key with its certificate by their shared ID, and that one with its issuers.
    /// Certificates that Java trusts are entries of their own.
    /// </summary>
    private static List<Entry> Join(Bags bags)
    {
        var names = bags.Certificates.Select(c =>
        {
            try
            {
                using var certificate = X509CertificateLoader.LoadCertificate(c.Der);
                return CertificateFinding.Names(certificate);
            }
            catch (CryptographicException) { throw Bad(); }
        }).ToList();
        var entries = new SortedDictionary<string, Entry>(StringComparer.Ordinal);
        void Add(string alias, string type, List<int> chain)
        {
            // Two entries can have one name.
            var unique = alias;
            for (var count = 2; entries.ContainsKey(unique); count++) unique = $"{alias}#{count}";
            entries.Add(unique, new Entry(unique, type, chain));
        }
        foreach (var key in bags.PrivateKeys)
        {
            var own = bags.Certificates.FindIndex(c => c.Labels.KeyId is not null && c.Labels.KeyId == key.KeyId);
            var chain = new List<int>();
            for (var next = own; next >= 0 && !chain.Contains(next);)
            {
                chain.Add(next);
                var (subject, issuer) = names[next];
                next = subject == issuer ? -1 : Enumerable.Range(0, names.Count).Where(i => names[i].Subject == issuer && !bags.Certificates[i].Labels.Trusted).DefaultIfEmpty(-1).First();
            }
            Add(key.Name ?? (own >= 0 ? names[own].Subject : key.KeyId ?? "unnamed"), "private_key", chain);
        }
        for (var i = 0; i < names.Count; i++)
            if (bags.Certificates[i].Labels is { Trusted: true, KeyId: null } labels)
                Add(labels.Name ?? names[i].Subject, "trusted_certificate", [i]);
        foreach (var key in bags.SecretKeys) Add(key.Name ?? key.KeyId ?? "unnamed", "secret_key", []);
        return [.. entries.Values];
    }
}
