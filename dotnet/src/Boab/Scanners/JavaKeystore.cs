using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Boab.Scanners;

/// <summary>
/// Minimal JKS and JCEKS reader. Port of the Rust edition's `src/scanners/jks.rs`. Protected key blobs
/// are skipped by length and never decoded. The password only checks the store's integrity digest, as
/// `keytool -list` does.
/// </summary>
internal sealed class JavaKeystore
{
    /// <param name="Certificates">DER, leaf first. Empty for secret keys.</param>
    /// <param name="SealAlgorithm">What a JCEKS secret key is sealed with, not the key's own algorithm.</param>
    public sealed record Entry(string Alias, string Type, List<byte[]> Certificates, string? SealAlgorithm);

    private const uint JksMagic = 0xFEEDFEED, JceksMagic = 0xCECECECE;
    private const uint MaxEntries = 100_000;

    public string StoreType { get; private init; } = "";
    public List<Entry> Entries { get; } = [];
    /// <summary>Whether the password matched the digest, or null when none was given.</summary>
    public bool? IntegrityVerified { get; private set; }

    public static bool IsJavaKeystore(byte[] bytes) =>
        bytes.Length >= 4 && BinaryPrimitives.ReadUInt32BigEndian(bytes) is JksMagic or JceksMagic;

    public static JavaKeystore Parse(byte[] bytes, string? password)
    {
        var reader = new Reader(bytes);
        var store = new JavaKeystore { StoreType = reader.U32() == JceksMagic ? "JCEKS" : "JKS" };
        var version = reader.U32();
        if (version is not (1 or 2)) throw new InvalidDataException($"unsupported keystore version {version}");
        var count = reader.U32();
        if (count > MaxEntries) throw new InvalidDataException($"keystore claims {count} entries");
        for (uint i = 0; i < count; i++)
        {
            var tag = reader.U32();
            var alias = reader.Utf();
            reader.Skip(8); // creation date
            switch (tag)
            {
                case 1:
                {
                    reader.Skip(reader.U32()); // encrypted private key, never decoded
                    var length = reader.U32();
                    if (length > MaxEntries) throw new InvalidDataException("certificate chain too long");
                    var chain = new List<byte[]>();
                    for (uint c = 0; c < length; c++) chain.Add(reader.Certificate(version));
                    store.Entries.Add(new Entry(alias, "private_key", chain, null));
                    break;
                }
                case 2:
                    store.Entries.Add(new Entry(alias, "trusted_certificate", [reader.Certificate(version)], null));
                    break;
                case 3 when store.StoreType == "JCEKS":
                    store.Entries.Add(new Entry(alias, "secret_key", [], new SealedObject(reader).SealAlgorithm()));
                    break;
                default:
                    throw new InvalidDataException($"unknown keystore entry tag {tag}");
            }
        }
        if (password is not null)
        {
            var body = bytes.AsSpan(0, reader.Position);
            if (bytes.Length < body.Length + 20) throw new InvalidDataException("keystore integrity digest missing");
            using var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
            sha1.AppendData(Encoding.BigEndianUnicode.GetBytes(password));
            sha1.AppendData("Mighty Aphrodite"u8);
            sha1.AppendData(body);
            store.IntegrityVerified = CryptographicOperations.FixedTimeEquals(sha1.GetHashAndReset(), bytes.AsSpan(body.Length, 20));
        }
        return store;
    }

    private sealed class Reader(byte[] bytes)
    {
        public int Position { get; private set; }

        public ReadOnlySpan<byte> Take(long count)
        {
            if (count < 0 || count > bytes.Length - Position) throw new InvalidDataException("truncated keystore");
            var span = bytes.AsSpan(Position, (int)count);
            Position += (int)count;
            return span;
        }

        public void Skip(long count) => Take(count);
        public byte U8() => Take(1)[0];
        public ushort U16() => BinaryPrimitives.ReadUInt16BigEndian(Take(2));
        public uint U32() => BinaryPrimitives.ReadUInt32BigEndian(Take(4));
        public string Utf() => ModifiedUtf8(Take(U16()));

        public byte[] Certificate(uint version)
        {
            if (version == 2) Utf(); // certificate type
            return Take(U32()).ToArray();
        }
    }

    /// <summary>
    /// Java's modified UTF-8: NUL is `C0 80` and characters outside the BMP are surrogate pairs of three
    /// bytes each. Invalid sequences become U+FFFD.
    /// </summary>
    private static string ModifiedUtf8(ReadOnlySpan<byte> bytes)
    {
        var units = new StringBuilder(bytes.Length);
        for (var i = 0; i < bytes.Length;)
        {
            int b = bytes[i];
            bool Continues(ReadOnlySpan<byte> all, int at) => at < all.Length && (all[at] & 0xC0) == 0x80;
            if (b < 0x80) { units.Append((char)b); i++; }
            else if ((b & 0xE0) == 0xC0 && Continues(bytes, i + 1))
            {
                units.Append((char)(((b & 0x1F) << 6) | (bytes[i + 1] & 0x3F)));
                i += 2;
            }
            else if ((b & 0xF0) == 0xE0 && Continues(bytes, i + 1) && Continues(bytes, i + 2))
            {
                units.Append((char)(((b & 0x0F) << 12) | ((bytes[i + 1] & 0x3F) << 6) | (bytes[i + 2] & 0x3F)));
                i += 3;
            }
            else { units.Append('\uFFFD'); i++; }
        }
        // Lone surrogates cannot be stored as JSON.
        return Encoding.Unicode.GetString(Encoding.Unicode.GetBytes(units.ToString()));
    }

    /// <summary>
    /// Walks one Java serialisation stream to find where a sealed secret key ends. Primitive arrays, which
    /// hold the sealed bytes, are skipped by length and never copied.
    /// </summary>
    private sealed class SealedObject
    {
        private const int MaxDepth = 64, MaxHandles = 10_000;
        private const uint BaseHandle = 0x7E0000;
        private const byte Null = 0x70, Reference = 0x71, ClassDesc = 0x72, Object = 0x73, String = 0x74, Array = 0x75, Class = 0x76,
            BlockData = 0x77, EndBlockData = 0x78, BlockDataLong = 0x7A, LongString = 0x7C, ProxyClassDesc = 0x7D, Enum = 0x7E;

        private sealed record Description(byte Flags, List<byte> Fields, char ArrayCode, Description? Parent);

        private readonly Reader _reader;
        /// <summary>Class descriptors by handle; null for every other object.</summary>
        private readonly List<Description?> _handles = [];
        private readonly List<string> _strings = [];
        private int _depth;

        public SealedObject(Reader reader)
        {
            _reader = reader;
            if (reader.U16() != 0xACED || reader.U16() != 5)
                throw new InvalidDataException("JCEKS secret key entry is not a Java serialisation stream");
            var tag = reader.U8();
            if (!SkipBlock(tag)) ReadObject(tag);
        }

        /// <summary>The last algorithm-like string in the stream.</summary>
        public string? SealAlgorithm() => _strings.FindLast(s =>
            s.StartsWith("PBE", StringComparison.Ordinal) || s.Contains("With", StringComparison.Ordinal) || s.StartsWith("AES", StringComparison.Ordinal));

        private bool SkipBlock(byte tag)
        {
            if (tag == BlockData) _reader.Skip(_reader.U8());
            else if (tag == BlockDataLong) _reader.Skip(_reader.U32());
            else return false;
            return true;
        }

        private int NewHandle(Description? description = null)
        {
            if (_handles.Count >= MaxHandles) throw new InvalidDataException("Java serialisation stream too large");
            _handles.Add(description);
            return _handles.Count - 1;
        }

        private Description? Referenced()
        {
            var index = (long)_reader.U32() - BaseHandle;
            if (index < 0 || index >= _handles.Count) throw new InvalidDataException("bad Java serialisation handle");
            return _handles[(int)index];
        }

        private void ReadObject() => ReadObject(_reader.U8());

        private void ReadObject(byte tag)
        {
            if (++_depth > MaxDepth) throw new InvalidDataException("Java serialisation stream nested too deeply");
            switch (tag)
            {
                case Null: break;
                case Reference: Referenced(); break;
                case ClassDesc or ProxyClassDesc: ReadDescription(tag); break;
                case Class: NewHandle(ReadDescription()); break;
                case String or LongString:
                {
                    long length = tag == String ? _reader.U16() : checked((long)BinaryPrimitives.ReadUInt64BigEndian(_reader.Take(8)));
                    var text = ModifiedUtf8(_reader.Take(length));
                    NewHandle();
                    _strings.Add(text);
                    break;
                }
                case Enum:
                    ReadDescription();
                    NewHandle();
                    ReadObject();
                    break;
                case Array:
                {
                    var code = ReadDescription()?.ArrayCode ?? '\0';
                    NewHandle();
                    long length = _reader.U32();
                    if (code is 'L' or '[') for (long i = 0; i < length; i++) ReadObject();
                    else _reader.Skip(length * PrimitiveSize(code));
                    break;
                }
                case Object:
                {
                    var classes = new Stack<Description>();
                    for (var d = ReadDescription(); d is not null; d = d.Parent) classes.Push(d);
                    NewHandle();
                    // Superclass data comes first.
                    foreach (var c in classes)
                    {
                        if ((c.Flags & 4) != 0) throw new InvalidDataException("externalizable classes are not supported");
                        if ((c.Flags & 2) == 0) continue;
                        foreach (var field in c.Fields)
                        {
                            if ((char)field is 'L' or '[') ReadObject();
                            else _reader.Skip(PrimitiveSize((char)field));
                        }
                        if ((c.Flags & 1) != 0) ReadAnnotation();
                    }
                    break;
                }
                default: throw new InvalidDataException($"unexpected Java serialisation tag 0x{tag:x}");
            }
            _depth--;
        }

        private static int PrimitiveSize(char code) => code switch
        {
            'B' or 'Z' => 1,
            'C' or 'S' => 2,
            'I' or 'F' => 4,
            'J' or 'D' => 8,
            _ => throw new InvalidDataException("unknown Java field type")
        };

        private void ReadAnnotation()
        {
            for (var tag = _reader.U8(); tag != EndBlockData; tag = _reader.U8())
                if (!SkipBlock(tag)) ReadObject(tag);
        }

        private Description? ReadDescription()
        {
            var tag = _reader.U8();
            return tag switch
            {
                Null => null,
                Reference => Referenced() ?? throw new InvalidDataException("Java handle is not a class descriptor"),
                ClassDesc or ProxyClassDesc => ReadDescription(tag),
                _ => throw new InvalidDataException("expected a Java class descriptor")
            };
        }

        private Description ReadDescription(byte tag)
        {
            if (++_depth > MaxDepth) throw new InvalidDataException("Java serialisation stream nested too deeply");
            var handle = NewHandle();
            var fields = new List<byte>();
            byte flags = 0;
            var arrayCode = '\0';
            if (tag == ProxyClassDesc)
            {
                var interfaces = _reader.U32();
                for (uint i = 0; i < interfaces; i++) _reader.Utf();
            }
            else
            {
                var name = _reader.Utf();
                if (name.Length > 1 && name[0] == '[') arrayCode = name[1];
                _reader.Skip(8); // serialVersionUID
                flags = _reader.U8();
                var count = _reader.U16();
                for (var i = 0; i < count; i++)
                {
                    var code = _reader.U8();
                    _reader.Utf(); // field name
                    if ((char)code is 'L' or '[') ReadObject(); // its class name
                    fields.Add(code);
                }
            }
            ReadAnnotation();
            var description = new Description(flags, fields, arrayCode, ReadDescription());
            _handles[handle] = description;
            _depth--;
            return description;
        }
    }
}
