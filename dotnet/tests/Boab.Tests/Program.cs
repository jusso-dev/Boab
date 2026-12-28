using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Boab.Core;
using Boab.Models;
using Boab.Reports;
using Boab.Scanners;

namespace Boab.Tests;

public static class Program
{
    private static int _passed;
    private static int _failed;

    public static async Task<int> Main(string[] args)
    {
        if (args is ["--serve-untrusted-tls"]) return await ServeUntrustedTlsAsync();

        var repoRoot = FindRepoRoot();
        Console.WriteLine($"Running Boab .NET 11 test suite (repo: {repoRoot})");

        Run("Scoring matches Rust ASD LATICE rubric", TestScoring);
        Run("Priority and tier match every golden Rust score", () => TestGoldenScores(repoRoot));
        Run("Workspace init, config, systems, and vendor registry", TestWorkspaceAndVendors);
        Run("Codebase scan and idempotent dedup", () => TestCodebaseScan(repoRoot));
        Run("Certificate store scan", () => TestCertScan(repoRoot));
        Run("Certificates and Java keystores match the Rust edition", () => TestCertificateGolden(repoRoot));
        Run("The machine is named as in the other editions", () => TestHostLabel(repoRoot));
        Run("Host crypto scan never opens private keys", () => TestHostScan(repoRoot));
        Run("Host scan inventories authorized_keys without comments or options", TestAuthorizedKeys);
        Run("KMS offline JSON scan", () => TestKmsScan(repoRoot));
        await RunAsync("Plans, snapshots, SHA-256 verify, diff, and NSA check", () => TestPlansSnapshotsCheckAsync(repoRoot));
        Run("All 6 report formats (JSON, CBOM, SARIF 2.1.0, MD, HTML themes, PDF)", () => TestReports(repoRoot));
        await RunAsync("Systems, plans, vendors and inventory print the documented formats", () => TestManageAsync(repoRoot));
        await RunAsync("Quickstart scans certificates and code, saves targets and checks guidance", () => TestQuickstartAsync(repoRoot));
        await RunAsync("Status gate needs complete coverage and prints the documented JSON", () => TestStatusAsync(repoRoot));
        Run("CBOM, SARIF, Markdown and check match the Rust edition", () => TestReportGoldens(repoRoot));
        Run("SARIF flags only vulnerable or unknown certificates past 2030", TestSarifDeadline);
        Run("A keystore that cannot be opened never retires certificates", TestUnreadableKeystore);
        Run("Certificate classification counts key and signature", TestCertificateClassification);
        Run("Library calls, configuration and commands are found in code", () => TestCryptoCalls(repoRoot));
        Run("Pinned library versions are compared with the first post-quantum release", () => TestLibraryVersions(repoRoot));
        Run("Only code blocks count in Markdown", () => TestMarkdown(repoRoot));
        Run("Key sizes given as an argument are recorded", () => TestKeySizes(repoRoot));
        Run("Crypto libraries are recognised in each language", () => TestCryptoImports(repoRoot));
        Run("Codebase scan follows ignore files, includes and excludes", TestIgnoreRules);
        Run("Codebase scan excludes, symlinks and key redaction", TestCodebaseHygiene);
        Run("Workspace lock, journal recovery and re-import", TestWorkspaceIntegrity);
        await RunAsync("CLI rejects unknown options and applies filters", TestCliStrictnessAsync);
        await RunAsync("TLS scan records untrusted endpoints", TestTlsUntrustedAsync);
        Run("Post-quantum probe setting and diff comparability", TestPqcProbeConsistency);
        Run("Post-quantum probe replies are classified like the Rust scanner", TestPqcProbeReplies);
        await RunAsync("Servers that start in plain text are asked for TLS and nothing more", () => TestStartTls(repoRoot));
        Run("TOML reader accepts valid manifests and rejects mistakes", TestToml);
        await RunAsync("Push sends the CBOM once, retries only what can recover and hides the token", TestPushAsync);
        Run("Text files written by Windows tools are read", () => TestWindowsText(repoRoot));
        Run("HTML report escapes workspace text and shortens names", TestHtmlEscaping);
        Run("Saving a workspace file changes only what changed", () => TestStableFiles(repoRoot));
        Run("Config is read as TOML and settings that do nothing are reported", TestConfigSettings);
        await RunAsync("Saved scan targets and scan run", () => TestScanTargetsAsync(repoRoot));
        await RunAsync("CLI end-to-end workflow and TLS rate-limit/air-gapped guards", () => TestCliEndToEndAsync(repoRoot));

        Console.WriteLine($"\nSummary: {_passed} passed, {_failed} failed");
        return _failed == 0 ? 0 : 1;
    }

    private static void Run(string name, Action test)
    {
        try
        {
            test();
            _passed++;
            Console.WriteLine($"  [PASS] {name}");
        }
        catch (Exception ex)
        {
            _failed++;
            Console.Error.WriteLine($"  [FAIL] {name}: {ex.Message}");
        }
    }

    private static async Task RunAsync(string name, Func<Task> test)
    {
        try
        {
            await test();
            _passed++;
            Console.WriteLine($"  [PASS] {name}");
        }
        catch (Exception ex)
        {
            _failed++;
            Console.Error.WriteLine($"  [FAIL] {name}: {ex.Message}");
        }
    }

    private static void Assert(bool cond, string msg)
    {
        if (!cond) throw new Exception(msg);
    }

    private static string MakeTempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"boab-dotnet-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static string FindRepoRoot()
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d != null)
        {
            if (File.Exists(Path.Combine(d.FullName, "Cargo.toml"))) return d.FullName;
            d = d.Parent;
        }
        return Directory.GetCurrentDirectory();
    }

    private static void TestScoring()
    {
        Assert(Scoring.AlgoVulnScore(new CryptoAsset { AlgorithmName = "MD5", PqcStatus = PqcStatus.Vulnerable }) == 10, "MD5 should score 10");
        Assert(Scoring.AlgoVulnScore(new CryptoAsset { AlgorithmName = "SHA-1", PqcStatus = PqcStatus.Vulnerable }) == 10, "SHA-1 should score 10");
        Assert(Scoring.AlgoVulnScore(new CryptoAsset { AlgorithmName = "3DES", PqcStatus = PqcStatus.Vulnerable }) == 10, "3DES should score 10");
        Assert(Scoring.AlgoVulnScore(new CryptoAsset { AlgorithmName = "RC4", PqcStatus = PqcStatus.Vulnerable }) == 10, "RC4 should score 10");

        var rsa2048 = new CryptoAsset { AlgorithmName = "RSA", PqcStatus = PqcStatus.Vulnerable };
        rsa2048.ParameterSet["key_size_bits"] = 2048;
        Assert(Scoring.AlgoVulnScore(rsa2048) == 9, "RSA-2048 should score 9");

        var rsa4096 = new CryptoAsset { AlgorithmName = "RSA", PqcStatus = PqcStatus.Vulnerable };
        rsa4096.ParameterSet["key_size_bits"] = 4096;
        Assert(Scoring.AlgoVulnScore(rsa4096) == 8, "RSA-4096 should score 8");

        Assert(Scoring.AlgoVulnScore(new CryptoAsset { AlgorithmName = "ML-KEM-768", PqcStatus = PqcStatus.Resistant }) == 1, "ML-KEM should score 1");
        Assert(Scoring.AlgoVulnScore(new CryptoAsset { AlgorithmName = "XMSS", PqcStatus = PqcStatus.Unknown }) == 1, "XMSS should score 1");
        Assert(Scoring.AlgoVulnScore(new CryptoAsset { AlgorithmName = "FN-DSA-512", PqcStatus = PqcStatus.Unknown }) == 1, "FN-DSA-512 should score 1");
        Assert(Scoring.AlgoVulnScore(new CryptoAsset { AlgorithmName = "X25519MLKEM768", PqcStatus = PqcStatus.Hybrid }) == 5, "Hybrid should score 5");
        Assert(Scoring.AlgoVulnScore(new CryptoAsset { AlgorithmName = "SecP384r1MLKEM1024", PqcStatus = PqcStatus.Unknown }) == 5, "SecP384r1MLKEM1024 should score 5 before P-384");
        Assert(Scoring.AlgoVulnScore(new CryptoAsset { AlgorithmName = "AES-256-GCM", PqcStatus = PqcStatus.SymmetricOk }) == 0, "AES-256 should score 0");

        // CBOM NIST quantum security levels match FIPS 203/204/205 and HQC/FN-DSA parameter sets.
        Assert(ReportWriters.NistQuantumSecurityLevel(new CryptoAsset { AlgorithmName = "ML-KEM-1024", PqcStatus = PqcStatus.Resistant }) == 5, "ML-KEM-1024 level 5");
        Assert(ReportWriters.NistQuantumSecurityLevel(new CryptoAsset { AlgorithmName = "ML-DSA-44", PqcStatus = PqcStatus.Resistant }) == 2, "ML-DSA-44 level 2");
        Assert(ReportWriters.NistQuantumSecurityLevel(new CryptoAsset { AlgorithmName = "SLH-DSA-SHA2-192f", PqcStatus = PqcStatus.Resistant }) == 3, "SLH-DSA-192 level 3");
        Assert(ReportWriters.NistQuantumSecurityLevel(new CryptoAsset { AlgorithmName = "FN-DSA-1024", PqcStatus = PqcStatus.Resistant }) == 5, "FN-DSA-1024 level 5");
        Assert(ReportWriters.NistQuantumSecurityLevel(new CryptoAsset { AlgorithmName = "HQC-128", PqcStatus = PqcStatus.Resistant }) == 1, "HQC-128 level 1");
        Assert(ReportWriters.NistQuantumSecurityLevel(new CryptoAsset { AlgorithmName = "RSA-2048", PqcStatus = PqcStatus.Vulnerable }) == 0, "RSA-2048 level 0");
        Assert(ReportWriters.NistQuantumSecurityLevel(new CryptoAsset { AlgorithmName = "ML-DSA", PqcStatus = PqcStatus.Resistant }) is null, "no level without a parameter set");

        var sys = new BoabSystem { Name = "Payments", Classification = Classification.Protected, Criticality = Criticality.MissionCritical, IsSoci = true, ExpectedDataLifetimeYears = 15 };
        var sc = Scoring.ScoreAsset(new CryptoAsset { AlgorithmName = "MD5", PqcStatus = PqcStatus.Vulnerable, MigrationDifficulty = MigrationDifficulty.Medium }, sys, DateTimeOffset.UtcNow);
        Assert(sc.TriageTier == 1 && sc.Priority >= 8.0, $"Broken MD5 on SOCI should be Tier 1 (got T{sc.TriageTier}, {sc.Priority})");
        // Only the asset's own classification counts, as docs/scoring.md says and the other editions do.
        Assert(sc.DataSensitivity == 0, $"the system's classification must not change the score (got {sc.DataSensitivity})");
        var marked = Scoring.ScoreAsset(new CryptoAsset { AlgorithmName = "MD5", PqcStatus = PqcStatus.Vulnerable, DataClassification = Classification.Protected }, sys, DateTimeOffset.UtcNow);
        Assert(marked.DataSensitivity == 6, $"PROTECTED should score 6 (got {marked.DataSensitivity})");
    }

    private static void TestGoldenScores(string repoRoot)
    {
        var path = Path.Combine(repoRoot, "powershell", "tests", "fixtures", "golden", "scores.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        var rows = 0;
        foreach (var row in doc.RootElement.GetProperty("table").EnumerateArray())
        {
            int V(int i) => row[i].GetInt32();
            var priority = Scoring.Priority(V(0), V(1), V(2), V(3), V(4));
            Assert(Math.Abs(priority - row[5].GetDouble()) < 0.01, $"priority {row} gave {priority}");
            Assert(Scoring.TriageTier(priority, V(4), V(0)) == V(6), $"tier {row}");
            rows++;
        }
        Assert(rows > 1000, "golden table is empty");
    }

    private static void TestWorkspaceAndVendors()
    {
        var tmp = MakeTempDir();
        try
        {
            var ws = BoabWorkspace.Init(tmp);
            var cfg = BoabWorkspace.LoadConfig(ws);
            Assert(cfg.AirGapped, "default workspace must be air-gapped");
            BoabWorkspace.SetConfigValue(cfg, "reporting.default_format", "pdf");
            BoabWorkspace.SaveConfig(ws, cfg);
            Assert(BoabWorkspace.LoadConfig(ws).DefaultFormat == "pdf", "config roundtrip failed");

            var reg = VendorRegistry.LoadMerged(ws);
            Assert(reg.Entries.Count >= 20, $"expected >= 20 bundled vendor entries, got {reg.Entries.Count}");
            var logo = VendorRegistry.LoadBannerLogoBytes();
            Assert(logo.Length > 10_000 && logo[0] == 0x89 && logo[1] == 0x50, "embedded Boab tree PNG invalid");
        }
        finally { Directory.Delete(tmp, true); }
    }

    private static void TestCodebaseScan(string repoRoot)
    {
        var tmp = MakeTempDir();
        try
        {
            var ws = BoabWorkspace.Init(tmp);
            var fixture = Path.Combine(repoRoot, "tests", "fixtures", "codebase");
            var scan1 = CodebaseScanner.ScanDirectory(fixture);
            Assert(scan1.Findings.Count >= 5, $"expected >= 5 codebase findings, got {scan1.Findings.Count}");
            int added1 = Dedup.PromoteIntoWorkspace(ws, scan1);
            Assert(added1 >= 5, "first scan should add inventory entries");

            var scan2 = CodebaseScanner.ScanDirectory(fixture);
            int added2 = Dedup.PromoteIntoWorkspace(ws, scan2);
            Assert(added2 == 0, $"second scan must be idempotent, got {added2} new entries");

            // The Rust test suite checks the same golden file, so both editions stay in step.
            var golden = JsonNode.Parse(File.ReadAllText(Path.Combine(repoRoot, "tests", "fixtures", "codebase.golden.json")))!.AsArray()
                .Select(g => SortKeys(g)!.ToJsonString()).ToHashSet(StringComparer.Ordinal);
            var actual = scan1.Findings.Select(f => new JsonObject
            {
                ["confidence"] = f.Confidence.ToString().ToLowerInvariant(),
                ["evidence"] = SortKeys(f.Evidence),
                ["location"] = f.SourceLocation.Replace('\\', '/')
            }.ToJsonString()).ToHashSet(StringComparer.Ordinal);
            Assert(actual.SetEquals(golden), $"findings differ from the golden file; missing: {golden.Except(actual).FirstOrDefault()} extra: {actual.Except(golden).FirstOrDefault()}");

            // PQC hybrid/pure and classical names keep their status.
            var extraDir = Path.Combine(tmp, "extra");
            Directory.CreateDirectory(extraDir);
            File.WriteAllText(Path.Combine(extraDir, "crypto.rs"),
                "const A = \"X25519MLKEM768\";\nconst B = \"SecP384r1MLKEM1024\";\nconst C = \"ML-KEM-1024\";\nconst D = \"ML-DSA-87\";\nconst E = \"FN-DSA-512\";\nconst F = \"XMSS\";\nconst G = \"Ed448\";\nconst H = \"SHA3-256\";\nconst I = \"secp256k1\";\n");
            var extraScan = CodebaseScanner.ScanDirectory(extraDir);
            bool HasFinding(string algo, string status) =>
                extraScan.Findings.Any(f =>
                    f.Evidence["algorithm_name"]?.GetValue<string>() == algo
                    && f.Evidence["pqc_status"]?.GetValue<string>() == status);
            Assert(HasFinding("X25519MLKEM768", "hybrid"), "X25519MLKEM768 should classify as hybrid");
            Assert(HasFinding("SecP384r1MLKEM1024", "hybrid"), "SecP384r1MLKEM1024 should classify as hybrid");
            Assert(HasFinding("ML-KEM-1024", "resistant"), "ML-KEM-1024 should classify as resistant");
            Assert(HasFinding("ML-DSA-87", "resistant"), "ML-DSA-87 should classify as resistant");
            Assert(HasFinding("FN-DSA", "resistant"), "FN-DSA-512 should classify as resistant");
            Assert(HasFinding("XMSS", "resistant"), "XMSS should classify as resistant");
            Assert(HasFinding("Ed448", "vulnerable"), "Ed448 should classify as vulnerable");
            Assert(HasFinding("SHA3-256", "symmetric_ok"), "SHA3-256 should classify as symmetric_ok");
            Assert(HasFinding("ECDSA-secp256k1", "vulnerable"), "secp256k1 should classify as ECDSA-secp256k1");
        }
        finally { Directory.Delete(tmp, true); }
    }

    private static JsonNode? SortKeys(JsonNode? node) => node is JsonObject o
        ? new JsonObject(o.OrderBy(p => p.Key, StringComparer.Ordinal).Select(p => KeyValuePair.Create(p.Key, SortKeys(p.Value))))
        : node?.DeepClone();

    private static void TestIgnoreRules() => WithTempDir(tmp =>
    {
        void Write(string rel, string text)
        {
            var path = Path.Combine(tmp, rel);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, text);
        }
        Write(".gitignore", "a/**/z.txt\n*.{bak,tmp}\n!q.tmp\n[a-c]?.cfg\n/only/*.py\nlogs/\nunclosed[\n");
        foreach (var name in new[] { "a/z.txt", "a/b/c/z.txt", "o.bak", "p.tmp", "q.tmp", "ab.cfg", "dz.cfg", "only/m.py", "only/s/m.py", "logs/x.txt", "sub/logs/x.txt", "sub/logs.txt", "unclosed[", "sub/deep.log", "sub/keep.log", "vendor/v.go", ".hidden.py", "utf16.txt" })
            Write(name, "MD5\n");
        Write("sub/.gitignore", "*.log\n!keep.log\n");
        File.WriteAllText(Path.Combine(tmp, "utf16.txt"), "MD5 \u00e9\n", System.Text.Encoding.Unicode);

        List<string> Found(string[]? excludes = null, string[]? includes = null) =>
            CodebaseScanner.ScanDirectory(tmp, null, excludes, includes).Findings.Select(f => f.SourceLocation.Replace('\\', '/')).Order(StringComparer.Ordinal).ToList();
        void Expect(List<string> found, params string[] want) =>
            Assert(found.SequenceEqual(want.Order(StringComparer.Ordinal).Select(w => w + ":1")), "unexpected files: " + string.Join(", ", found));

        Expect(Found(), "dz.cfg", "only/s/m.py", "q.tmp", "sub/keep.log", "sub/logs.txt", "utf16.txt");
        Expect(Found(["sub", "q.tmp"]), "dz.cfg", "only/s/m.py", "utf16.txt");
        // An include limits the scan and can bring back a default exclude; an exclude still wins.
        Expect(Found(includes: ["*.go", "*.py"]), ".hidden.py", "only/m.py", "only/s/m.py");
        Expect(Found(["only"], ["vendor", "vendor/**", "*.py"]), ".hidden.py", "vendor/v.go");
        var rejected = false;
        try { Found(["bad{"]); }
        catch (InvalidOperationException ex) { rejected = ex.Message.Contains("bad{"); }
        Assert(rejected, "an invalid exclude pattern must be reported");
    });

    private static void TestCertScan(string repoRoot)
    {
        var tmp = MakeTempDir();
        try
        {
            var ws = BoabWorkspace.Init(tmp);
            var fixture = Path.Combine(repoRoot, "tests", "fixtures", "certs");
            if (!Directory.Exists(fixture)) return;
            var scan = CertStoreScanner.ScanDirectory(fixture);
            Assert(scan.Findings.Count >= 1, $"expected >= 1 cert finding, got {scan.Findings.Count}");
            Dedup.PromoteIntoWorkspace(ws, scan);
            Assert(BoabWorkspace.LoadInventory(ws).Any(a => a.AssetType == AssetType.Certificate), "inventory should have certificate assets");
        }
        finally { Directory.Delete(tmp, true); }
    }

    private static void TestHostScan(string repoRoot) => WithTempDir(tmp =>
    {
        // The Rust test suite checks the same golden file, so both editions stay in step.
        var fixtures = Path.Combine(repoRoot, "tests", "fixtures", "host");
        foreach (var name in new[] { "rhel9", "vpn01", "web01", "debian13", "alpine318", "db01", "db02" })
        {
            var ws = BoabWorkspace.Init(Path.Combine(tmp, name));
            Dedup.PromoteIntoWorkspace(ws, HostScanner.ScanHost(Path.Combine(fixtures, name)));
            var actual = JsonNode.Parse(File.ReadAllText(ws.InventoryPath))!.AsArray()
                .ToDictionary(a => a!["parameter_set"]!["asset_key"]!.GetValue<string>(), a => a!.AsObject());
            var golden = JsonNode.Parse(File.ReadAllText(Path.Combine(fixtures, name + ".golden.json")))!.AsArray();
            Assert(actual.Count == golden.Count, $"expected {golden.Count} assets, got {actual.Count}");
            foreach (var expected in golden.Select(g => g!.AsObject()))
            {
                var key = expected["parameter_set"]!["asset_key"]!.GetValue<string>();
                Assert(actual.TryGetValue(key, out var asset), $"missing asset {key}");
                foreach (var (field, value) in expected)
                    Assert(JsonNode.DeepEquals(value, asset![field]), $"{key} {field}: expected {value?.ToJsonString()}, got {asset[field]?.ToJsonString()}");
            }
            Assert(!File.ReadAllText(ws.InventoryPath).Contains("NOT-A-REAL-SECRET"), "a VPN secret was recorded");
        }

        // Absolute links stay inside the scanned root, and private keys are never opened.
        var root = Path.Combine(tmp, "root");
        var sshDir = Directory.CreateDirectory(Path.Combine(root, "etc", "ssh")).FullName;
        File.WriteAllText(Path.Combine(sshDir, "ssh_host_mldsa87_key"), "PRIVATE-KEY-MARKER");
        File.WriteAllText(Path.Combine(sshDir, "ssh_host_rsa_key.pub"), "not a key\n");
        File.WriteAllText(Path.Combine(sshDir, "ssh_host_rsa_key"), "PRIVATE-KEY-MARKER");
        if (!OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(Path.Combine(root, "opt"));
            File.WriteAllText(Path.Combine(root, "opt", "sshd"), "KexAlgorithms xwing-sha256,ml-kem-1024\n");
            File.CreateSymbolicLink(Path.Combine(sshDir, "sshd_config"), "/opt/sshd");
            File.SetUnixFileMode(Path.Combine(sshDir, "ssh_host_rsa_key"), UnixFileMode.None);
        }
        var scan = HostScanner.ScanHost(root, "web01");
        Assert(scan.ErrorMessage == null, $"unexpected collection error: {scan.ErrorMessage}");
        var found = scan.Findings.Select(f => $"{f.Evidence["algorithm_name"]} {f.Evidence["pqc_status"]}").Order(StringComparer.Ordinal).ToList();
        string[] want = OperatingSystem.IsWindows()
            ? ["ML-DSA-87 resistant", "RSA vulnerable"]
            : ["ML-DSA-87 resistant", "ML-KEM-1024 resistant", "RSA vulnerable", "X-Wing hybrid"];
        Assert(found.SequenceEqual(want), "unexpected findings: " + string.Join("; ", found));
        Assert(!JsonSerializer.Serialize(scan, BoabJson.Options).Contains("PRIVATE-KEY-MARKER"), "private key content leaked");

        if (!OperatingSystem.IsWindows() && Environment.UserName != "root")
        {
            File.SetUnixFileMode(Path.Combine(root, "opt", "sshd"), UnixFileMode.None);
            var partial = HostScanner.ScanHost(root, "web01");
            Assert(partial.ErrorMessage != null && partial.Config["collection_errors"]!.ToJsonString().Contains("/etc/ssh/sshd_config"), "an unreadable file must make the scan incomplete");
        }
    });

    private static void TestAuthorizedKeys() => WithTempDir(tmp =>
    {
        // Throwaway public keys; the private halves were never kept.
        const string Rsa1024 = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDMLr8+Er9ap4CTPH/tQpQzTUG1wblBmGQnz8HQR6hHWEtXVrhqD4qKOkjg7FZJXuIuO9huzbAK1XvNil3RWC48BAbLep68HZgJNSNc/GvMTn6+Bxl3FuMyHO68Y6bz4GU0wuFGt7INck0a/TQhEGc9dqyB3TuUoK6I12laSw5rXw==";
        const string Rsa3072 = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDZoVEWzBP6S5l9ZgUifUhRlsOVWINMH4tj8JCtC6j8TpRK3AT2vwHlSXHDT6NRN6uXhXsuafMhOAA75pehdBV7xhhQksLWdvN25n0avY1xP9F2BG8GaVOrTLSye5CZ1O2aJT2Hi2kqlffP61ueeJMIlRU07IsOh4+Jy6gUKGSSsW+I2EqWxyMAzSHyTUzFOz9FrjeJjMTGpNyT/W5A90rAgG9GMbDerc/4ordoMimB0D8iMJdycIQDkhsfyHJeXcAm/scvs1aa6x41c/R8i+7qWQTIRDxAVL0icocJ1F5hnFMgppWQO6pCPIMdsZDZ6IGgvh1DVbjojSzAmIKPvwYCQqIyufLdYYhmgsqYQPqN6fQY4gIrnFJg40YgbJ61O6Mk4krN09jkP53c4IQYbxETnjDZ5ayJbuIuItr7A8sdKnqrLK3+Bm50D47/l6sODeDJj8SYhQ2wN+Lm2/W5mPmdjtIyhcOjezLmGyxosjkUZyJYQk9zV+qHMDq7m5w+A00=";
        const string Ed25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPl1Ly+EiBrlSsTZcf2NEfVtTBh1RSB/m88xYf7eI2RT";
        const string Ecdsa384 = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBA/IFrcIiBCKK8Z7ClONYPpP1MQP7NE9DrhkZkqLUb/yopw4g7HXT+I4qdwTSt0zeKZpp9xhmvBSUaHGtuuwsEcU6yFEvprJoNIaUp9X48dSFEddNpyzf082+tDn/hXzNw==";
        var root = Path.Combine(tmp, "root");
        void Write(string rel, string text)
        {
            var path = Path.Combine(root, rel);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, text);
        }
        Write("etc/passwd", "root:x:0:0:root:/root:/bin/sh\ntoor:x:0:0:alias:/root:/bin/sh\nnobody:x:99:99:Nobody:/dev/null:/bin/false\nalice:x:1000:1000:Alice Example:/home/alice:/bin/sh\n");
        Write("root/.ssh/authorized_keys", Rsa1024);
        Write("home/alice/.ssh/authorized_keys", $"# laptop\n{Ed25519} alice@secret-laptop\ncommand=\"/opt/backup --token hunter2, now\",no-pty {Rsa3072} backup\ncert-authority,principals=\"ops\" {Ecdsa384} ca\n{Ed25519} duplicate\nnot a key\n");
        Write("home/bob/.ssh/authorized_keys2", Ed25519);

        static List<string> Summary(Scan scan) => scan.Findings
            .Where(f => f.Evidence["kind"]!.GetValue<string>() == "ssh_authorized_key")
            .Select(f => (f.Evidence, P: f.Evidence["parameter_set"]!))
            .Select(x => $"{x.P["user"]} {x.Evidence["algorithm_name"]} {x.P["key_size_bits"]} {x.P["cert_authority"]}")
            .Order(StringComparer.Ordinal).ToList();
        var scan = HostScanner.ScanHost(root, "bastion01");
        Assert(scan.ErrorMessage == null, $"unexpected collection error: {scan.ErrorMessage}");
        Assert(Summary(scan).SequenceEqual(["alice ECDSA-P384 384 true", "alice Ed25519 256 false", "alice RSA 3072 false", "bob Ed25519 256 false", "root RSA 1024 false"]), "unexpected keys: " + string.Join("; ", Summary(scan)));
        var json = JsonSerializer.Serialize(scan, BoabJson.Options);
        foreach (var secret in new[] { "hunter2", "secret-laptop", "principals", "Alice Example" })
            Assert(!json.Contains(secret), $"{secret} was recorded");

        // Skipping user keys keeps the ones already recorded.
        var ws = BoabWorkspace.Init(Path.Combine(tmp, "ws"));
        Dedup.PromoteIntoWorkspace(ws, scan);
        Dedup.PromoteIntoWorkspace(ws, HostScanner.ScanHost(root, "bastion01", skipUserKeys: true));
        Assert(BoabWorkspace.LoadInventory(ws).Count == 5, "skipping user keys must not retire them");
        File.Delete(Path.Combine(root, "root", ".ssh", "authorized_keys"));
        Dedup.PromoteIntoWorkspace(ws, HostScanner.ScanHost(root, "bastion01"));
        Assert(BoabWorkspace.LoadInventory(ws).Count == 4, "a removed key must leave the inventory");

        Write("etc/ssh/sshd_config", "AuthorizedKeysFile /etc/ssh/keys/%u none\nMatch User bob\n  AuthorizedKeysFile .ssh/authorized_keys2\n");
        Write("etc/ssh/keys/alice", Rsa3072);
        Assert(Summary(HostScanner.ScanHost(root, "bastion01")).SequenceEqual(["alice RSA 3072 false"]), "AuthorizedKeysFile must be honoured");
    });

    private static void TestKmsScan(string repoRoot)
    {
        // Unit checks on expanded KMS PQC/hybrid/symmetric spec mapping
        Assert(KmsScanner.MapSpec("ML_DSA_87") == ("ML-DSA-87", null, PqcStatus.Resistant), "ML_DSA_87 should map to ML-DSA-87 resistant");
        Assert(KmsScanner.MapSpec("ML_KEM_1024_HYBRID") == ("ML-KEM-1024", null, PqcStatus.Hybrid), "ML_KEM_1024_HYBRID should map to ML-KEM-1024 hybrid");
        Assert(KmsScanner.MapSpec("SLH_DSA_SHA2_128F") == ("SLH-DSA-SHA2-128f", null, PqcStatus.Resistant), "SLH_DSA_SHA2_128F should map to SLH-DSA-SHA2-128f resistant");
        Assert(KmsScanner.MapSpec("FN_DSA_512") == ("FN-DSA-512", null, PqcStatus.Resistant), "FN_DSA_512 should map to FN-DSA-512 resistant");
        Assert(KmsScanner.MapSpec("XMSS_SHA2_10_256") == ("XMSS", null, PqcStatus.Resistant), "XMSS should map to resistant");
        Assert(KmsScanner.MapSpec("HMAC_SHA3_256") == ("HMAC-SHA3-256", 256, PqcStatus.SymmetricOk), "HMAC_SHA3_256 should map to symmetric_ok");
        Assert(KmsScanner.MapSpec("HMAC_SHA1") == ("HMAC-SHA1", 160, PqcStatus.Vulnerable), "HMAC_SHA1 should map to vulnerable");
        Assert(KmsScanner.MapSpec("ECC_SECG_P256K1") == ("ECDSA-secp256k1", 256, PqcStatus.Vulnerable), "ECC_SECG_P256K1 should map to ECDSA-secp256k1");
        Assert(KmsScanner.MapSpec("ECC_NIST_EDWARDS448") == ("Ed448", 456, PqcStatus.Vulnerable), "ECC_NIST_EDWARDS448 should map to Ed448");

        var fixture = Path.Combine(repoRoot, "tests", "fixtures", "kms");
        if (!Directory.Exists(fixture)) return;
        foreach (var file in Directory.GetFiles(fixture, "*.json"))
            Assert(KmsScanner.ScanFiles([file]).Findings.Count >= 1, $"expected KMS findings in {Path.GetFileName(file)}");

        // The Rust test suite checks the same golden file, so both editions stay in step.
        var golden = JsonNode.Parse(File.ReadAllText(Path.Combine(repoRoot, "tests", "fixtures", "kms.golden.json")))!.AsArray();
        var all = KmsScanner.ScanFiles(Directory.GetFiles(fixture, "*.json").Order(StringComparer.Ordinal)).Findings;
        Assert(all.Count == golden.Count, $"expected {golden.Count} KMS keys, got {all.Count}");
        foreach (var (expected, actual) in golden.Zip(all))
        {
            Assert(JsonNode.DeepEquals(expected!["evidence"], actual.Evidence), $"KMS evidence differs: {expected["evidence"]!.ToJsonString()} vs {actual.Evidence.ToJsonString()}");
            Assert(expected["source_location"]!.GetValue<string>() == actual.SourceLocation, "KMS source location differs");
        }

        // Appending one export per key gives a file with several JSON documents.
        var described = KmsScanner.ScanFiles([Path.Combine(fixture, "aws-describe-key.json")]);
        Assert(described.Findings.Count == 3, $"expected every concatenated document, got {described.Findings.Count}");
    }

    /// <summary>Snapshots saved by the Rust edition, by older versions of this one, and JSON reports.</summary>
    private static void CheckSharedSnapshots(string repoRoot, BoabWorkspace ws)
    {
        var shared = Path.Combine(repoRoot, "tests", "fixtures", "reports", "snapshot.json");
        var rust = Snapshots.LoadForDiff(ws, shared);
        Assert(rust.Assets.Count == rust.Count("total_assets") && rust.Assets.Count > 40, "the Rust snapshot was misread");
        var tampered = Path.Combine(ws.Root, "tampered.json");
        File.WriteAllText(tampered, File.ReadAllText(shared).Replace("\"triage_tier\": 1", "\"triage_tier\": 2"));
        Assert(!Snapshots.Verify(Snapshots.Load(ws, tampered)), "a changed snapshot must fail verification");

        // Before the shared format this edition saved the whole inventory.
        var systems = BoabWorkspace.LoadSystems(ws).OrderBy(s => s.Id).ToList();
        var inventory = BoabWorkspace.LoadInventory(ws).OrderBy(a => a.Id).ToList();
        var digest = BoabWorkspace.Sha256Hex(JsonSerializer.Serialize(new { systems, inventory }, BoabJson.CompactOptions));
        var older = Path.Combine(ws.SnapshotsDir, "older.json");
        File.WriteAllText(older, JsonSerializer.Serialize(new { schema_version = 1, label = "older", created_at = DateTimeOffset.UtcNow, content_sha256 = digest, systems, inventory }, BoabJson.Options));
        var report = Path.Combine(ws.Root, "report.json");
        ReportWriters.WriteJson(ws, report);
        foreach (var path in new[] { "older", report })
        {
            var diff = Snapshots.Diff(Snapshots.LoadForDiff(ws, path), Snapshots.BuildLive(ws, "live"));
            Assert(diff.Added.Count + diff.Removed.Count + diff.Changed.Count == 0, $"{path} should match the workspace");
        }
        File.WriteAllText(older, File.ReadAllText(older).Replace("\"name\": \"MD5\"", "\"name\": \"SHA-256\""));
        var refused = false;
        try { Snapshots.LoadForDiff(ws, "older"); }
        catch (InvalidOperationException ex) { refused = ex.Message.Contains("integrity check FAILED"); }
        Assert(refused, "a changed older snapshot must be refused");
        File.Delete(older);
    }

    private static async Task TestPlansSnapshotsCheckAsync(string repoRoot)
    {
        var tmp = MakeTempDir();
        try
        {
            var ws = BoabWorkspace.Init(tmp);
            var scan = CodebaseScanner.ScanDirectory(Path.Combine(repoRoot, "tests", "fixtures", "codebase"));
            Dedup.PromoteIntoWorkspace(ws, scan);

            var plan = Plans.Generate(ws, TargetMilestone.Y2030);
            Assert(plan.Items.Count > 0, "expected 2030 plan items");

            var (snap, _) = Snapshots.Save(ws, "baseline");
            Assert(Snapshots.Verify(Snapshots.Load(ws, "baseline")), "snapshot SHA-256 verify failed");
            var diff = Snapshots.Diff(snap, Snapshots.BuildLive(ws, "live"));
            Assert(diff.Added.Count == 0 && diff.Removed.Count == 0 && diff.Changed.Count == 0, "diff against unchanged workspace should be empty");
            CheckSharedSnapshots(repoRoot, ws);

            var asd = Guidance.Check(ws, "asd");
            Assert(asd.Total(Severity.High) > 0 && asd.Actions.SelectMany(a => a.Items).Any(i => i.Controls.Contains("ISM-1917")), "expected ASD findings with ISM controls");
            Assert(Guidance.RenderText(asd, 1).Contains("(use --limit 0 to show all)"), "--limit should cap the list");
            Assert(Guidance.RenderMarkdown(asd).Contains("| Severity | Asset | Controls |"), "Markdown check report is missing its table");
            var rejected = false;
            try { Guidance.Check(ws, "nope"); }
            catch (InvalidOperationException ex) { rejected = ex.Message.Contains("unknown guidance profile"); }
            Assert(rejected, "an unknown profile must be refused");

            // System-scoped check, plan show CSV, and certificate lifecycle inventory filters via CLI.
            Assert(await Boab.Program.Main(["--workspace", tmp, "system", "add", "--name", "Payments", "--classification", "protected"]) == 0, "system add failed");
            Assert(await Boab.Program.Main(["--workspace", tmp, "check", "--guidance", "asd-pqc", "--system", "Payments", "--format", "json"]) == 0, "check --system failed");
            Assert(await Boab.Program.Main(["--workspace", tmp, "plan", "show", plan.Id.ToString(), "--format", "csv"]) == 0, "plan show --format csv failed");
            Assert(await Boab.Program.Main(["--workspace", tmp, "inventory", "list", "--expired", "--format", "json"]) == 0, "inventory list --expired failed");
            Assert(await Boab.Program.Main(["--workspace", tmp, "inventory", "list", "--expiring-within", "30", "--format", "csv"]) == 0, "inventory list --expiring-within failed");
            Assert(await Boab.Program.Main(["--workspace", tmp, "inventory", "list", "--valid-past-2030", "--format", "json"]) == 0, "inventory list --valid-past-2030 failed");
            Assert(await Boab.Program.Main(["--workspace", tmp, "inventory", "list", "--expired", "--expiring-within", "30"]) == 1, "conflicting --expired and --expiring-within must fail");
        }
        finally { Directory.Delete(tmp, true); }
    }

    private static void TestSarifDeadline()
    {
        const long endOf2030 = 1_924_992_000;
        var tmp = MakeTempDir();
        try
        {
            var ws = BoabWorkspace.Init(tmp);
            CryptoAsset Cert(string name, PqcStatus status, long notAfter) => new()
            {
                AssetType = AssetType.Certificate,
                AlgorithmName = "RSA-3072",
                Name = name,
                PqcStatus = status,
                QuantumVulnerable = true,
                ParameterSet = new System.Text.Json.Nodes.JsonObject { ["not_after_unix"] = notAfter }
            };
            BoabWorkspace.SaveInventory(ws,
            [
                Cert("vulnerable", PqcStatus.Vulnerable, endOf2030),
                Cert("unknown", PqcStatus.Unknown, endOf2030),
                Cert("hybrid", PqcStatus.Hybrid, endOf2030),
                Cert("hybrid-expired", PqcStatus.Hybrid, 1_717_200_000)
            ]);
            var output = Path.Combine(tmp, "deadline.sarif.json");
            ReportWriters.WriteSarif(ws, output);
            using var doc = JsonDocument.Parse(File.ReadAllText(output));
            var results = doc.RootElement.GetProperty("runs")[0].GetProperty("results").EnumerateArray().ToList();
            string RuleFor(string name) => results
                .Single(r => r.GetProperty("locations")[0].GetProperty("physicalLocation").GetProperty("artifactLocation").GetProperty("uri").GetString() == name)
                .GetProperty("ruleId").GetString()!;
            Assert(RuleFor("vulnerable") == "BOAB-PQC-002", "vulnerable certificate past 2030 must breach the deadline");
            Assert(RuleFor("unknown") == "BOAB-PQC-002", "unknown certificate past 2030 must breach the deadline");
            Assert(RuleFor("hybrid") == "BOAB-PQC-005", "hybrid certificate past 2030 must not breach the deadline");
            Assert(RuleFor("hybrid-expired") == "BOAB-PQC-002", "expired hybrid certificate must be flagged");
        }
        finally { Directory.Delete(tmp, true); }
    }

    private static void TestReports(string repoRoot)
    {
        var tmp = MakeTempDir();
        try
        {
            var ws = BoabWorkspace.Init(tmp);
            var sys = new BoabSystem { Name = "Public Portal", Classification = Classification.Protected, Criticality = Criticality.Essential, IsSoci = true };
            BoabWorkspace.SaveSystems(ws, new List<BoabSystem> { sys });
            var scan = CodebaseScanner.ScanDirectory(Path.Combine(repoRoot, "tests", "fixtures", "codebase"));
            Dedup.PromoteIntoWorkspace(ws, scan, sys.Id);
            Plans.Generate(ws, TargetMilestone.Y2028);

            var jsonOut = Path.Combine(tmp, "report.json");
            ReportWriters.WriteJson(ws, jsonOut);
            using (var doc = JsonDocument.Parse(File.ReadAllText(jsonOut)))
                Assert(doc.RootElement.GetProperty("metadata").GetProperty("tool").GetString() == "boab", "JSON metadata mismatch");

            var cbomOut = Path.Combine(tmp, "bom.cdx.json");
            ReportWriters.WriteCbom(ws, cbomOut);
            using (var doc = JsonDocument.Parse(File.ReadAllText(cbomOut)))
                Assert(doc.RootElement.GetProperty("specVersion").GetString() == "1.6", "CBOM specVersion mismatch");

            var mdOut = Path.Combine(tmp, "readiness.md");
            ReportWriters.WriteMarkdown(ws, mdOut);
            Assert(File.ReadAllText(mdOut).Contains("# Boab PQC Readiness Report"), "Markdown heading missing");

            var sarifOut = Path.Combine(tmp, "boab.sarif.json");
            ReportWriters.WriteSarif(ws, sarifOut);
            using (var doc = JsonDocument.Parse(File.ReadAllText(sarifOut)))
            {
                Assert(doc.RootElement.GetProperty("version").GetString() == "2.1.0", "SARIF version mismatch");
                var run0 = doc.RootElement.GetProperty("runs")[0];
                Assert(run0.GetProperty("tool").GetProperty("driver").GetProperty("rules").GetArrayLength() == 5, "expected 5 SARIF rules");
                var results = run0.GetProperty("results");
                Assert(results.GetArrayLength() > 0, "expected SARIF results on fixture codebase");
                Assert(!string.IsNullOrEmpty(results[0].GetProperty("partialFingerprints").GetProperty("boab/snapshotKey/v1").GetString()), "missing SARIF fingerprint");
            }

            foreach (var th in new[] { HtmlTheme.Auto, HtmlTheme.Light, HtmlTheme.Dark, HtmlTheme.Kimberley, HtmlTheme.Ocean, HtmlTheme.HighContrast })
            {
                var html = HtmlReport.Render(ws, th);
                Assert(html.Contains("<!DOCTYPE html>"), $"HTML theme {th} invalid");
            }

            // Public-styled PDF HTML assertions
            var pdfHtml = PdfReport.RenderHtml(ws, new PdfOptions { Theme = HtmlTheme.Auto, Title = "example.gov.au" });
            Assert(pdfHtml.Contains("data:image/png;base64,"), "PDF HTML missing embedded Boab tree PNG");
            Assert(pdfHtml.Contains("--brand:#3d1b10"), "PDF HTML should default to Kimberley palette");
            Assert(pdfHtml.Contains("example.gov.au - Post-Quantum Cryptography Readiness Report"), "PDF HTML missing custom title");
            Assert(pdfHtml.Contains("https://github.com/jusso-dev/Boab"), "PDF HTML missing Boab repo link");
            Assert(!pdfHtml.Contains("<div class=\"marking\">"), "PDF HTML must NOT contain protective marking banners");
            Assert(!pdfHtml.Contains("PROTECTED"), "PDF HTML must NOT contain PROTECTED header");

            // End-to-end PDF render if Chrome/Edge/WeasyPrint is installed
            var pdfOut = Path.Combine(tmp, "readiness.pdf");
            try
            {
                PdfReport.Write(ws, pdfOut, new PdfOptions { Theme = HtmlTheme.Kimberley, Title = "example.gov.au" });
                var bytes = File.ReadAllBytes(pdfOut);
                Assert(bytes.Length > 10_000 && System.Text.Encoding.ASCII.GetString(bytes, 0, 5) == "%PDF-", "invalid PDF output");
            }
            catch (InvalidOperationException ex) when (ex.Message.Contains("no supported PDF renderer found"))
            {
                // Acceptable on headless CI without Chrome
            }
        }
        finally { Directory.Delete(tmp, true); }
    }

    private static void WithTempDir(Action<string> body)
    {
        var tmp = MakeTempDir();
        try { body(tmp); }
        finally { Directory.Delete(tmp, true); }
    }

    private static X509Certificate2 SelfSigned(string cn, int bits = 2048)
    {
        using var rsa = RSA.Create(bits);
        var req = new CertificateRequest($"CN={cn}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    }

    private static void TestUnreadableKeystore() => WithTempDir(tmp =>
    {
        var ws = BoabWorkspace.Init(Path.Combine(tmp, "ws"));
        var store = Directory.CreateDirectory(Path.Combine(tmp, "store")).FullName;
        using (var cert = SelfSigned("keystore.example"))
            File.WriteAllBytes(Path.Combine(store, "app.p12"), cert.Export(X509ContentType.Pkcs12, "right"));
        var good = Path.Combine(tmp, "good");
        var bad = Path.Combine(tmp, "bad");
        File.WriteAllText(good, "right\n");
        File.WriteAllText(bad, "hunter2\n");
        Dedup.PromoteIntoWorkspace(ws, CertStoreScanner.ScanDirectory(store, good));
        Assert(BoabWorkspace.LoadInventory(ws).Count == 2, "keystore certificate or entry missing");
        var failed = CertStoreScanner.ScanDirectory(store, bad);
        Assert(failed.ErrorMessage?.Contains("incomplete") == true && !failed.ErrorMessage.Contains("hunter2"), "wrong password must be reported without the password");
        Dedup.PromoteIntoWorkspace(ws, failed);
        Assert(BoabWorkspace.LoadInventory(ws).Count == 2, "a wrong password emptied the inventory");
    });

    /// <summary>The name is part of a keystore entry's identity, so every edition has to find the same one.</summary>
    private static void TestHostLabel(string repoRoot)
    {
        var before = Environment.GetEnvironmentVariable("HOSTNAME");
        try
        {
            Environment.SetEnvironmentVariable("HOSTNAME", " web01.example.test ");
            var store = Path.Combine(repoRoot, "tests", "fixtures", "keystores");
            var keys = CertStoreScanner.ScanDirectory(Path.Combine(store, "app.jks"), Path.Combine(store, "password.txt")).Findings.Where(f => f.Evidence["kind"]!.GetValue<string>() == "keystore_entry").ToList();
            Assert(keys.Count > 0 && keys.All(f => f.Evidence["parameter_set"]!["host"]!.GetValue<string>() == "web01.example.test"), "keystore entries must have the full host name");
        }
        finally { Environment.SetEnvironmentVariable("HOSTNAME", before); }
    }

    private static void TestCertificateGolden(string repoRoot)
    {
        // The Rust test suite checks the same golden file, so both editions stay in step.
        var fixtures = BoabWorkspace.CanonicalPath(Path.Combine(repoRoot, "tests", "fixtures"));
        var golden = JsonNode.Parse(File.ReadAllText(Path.Combine(fixtures, "certificates.golden.json")))!.AsArray();
        var password = Path.Combine(fixtures, "keystores", "password.txt");
        var found = new[] { Path.Combine("keystores", "app.jks"), "jceks", "certs", "certs-modern", "certs-embedded", Path.Combine("certs-embedded", "config"), Path.Combine("keystores", "truststore.p12"), "pkcs12" }
            .SelectMany(p => CertStoreScanner.ScanDirectory(Path.Combine(fixtures, p), password, "fixture").Findings).ToList();
        Assert(found.Count == golden.Count, $"expected {golden.Count} certificate findings, got {found.Count}");
        var escaped = JsonSerializer.Serialize(fixtures).Trim('"');
        foreach (var (expected, actual) in golden.Zip(found))
        {
            var evidence = JsonNode.Parse(actual.Evidence.ToJsonString().Replace(escaped, "<ROOT>"));
            if (!OperatingSystem.IsWindows())
                Assert(JsonNode.DeepEquals(expected!["evidence"], evidence), $"certificate evidence differs: {expected["evidence"]!.ToJsonString()} vs {evidence!.ToJsonString()}");
        }

        // A wrong password is reported, but the entries are still listed.
        WithTempDir(tmp =>
        {
            var wrong = Path.Combine(tmp, "wrong");
            File.WriteAllText(wrong, "not-the-password");
            var entries = CertStoreScanner.ScanDirectory(Path.Combine(fixtures, "keystores", "app.jks"), wrong, "fixture").Findings
                .Where(f => f.Evidence["kind"]!.GetValue<string>() == "keystore_entry").ToList();
            Assert(entries.Count == 3 && entries.All(e => !e.Evidence["parameter_set"]!["integrity_verified"]!.GetValue<bool>()), "a wrong password must leave entries unverified");
            var refused = CertStoreScanner.ScanDirectory(Path.Combine(fixtures, "keystores", "truststore.p12"), wrong, "fixture");
            Assert(refused.ErrorMessage?.EndsWith("not a readable PKCS#12 store (wrong or missing password, or damaged file)", StringComparison.Ordinal) == true, $"unexpected PKCS#12 error: {refused.ErrorMessage}");
            // A damaged PKCS#12 store is an error, never a crash.
            var whole = File.ReadAllBytes(Path.Combine(fixtures, "pkcs12", "unprotected.pfx"));
            var secret = File.ReadAllText(password).Trim();
            for (var i = 0; i < whole.Length; i++)
                foreach (var value in new byte[] { 0x00, 0x30, 0x80, 0xff })
                {
                    byte[] damaged = [.. whole];
                    damaged[i] = value;
                    foreach (var attempt in new[] { damaged, whole[..i] })
                        try { Pkcs12Store.Parse(attempt, secret); }
                        catch (InvalidDataException) { }
                }
            // Truncated stores are listed as unreadable, never a crash.
            var bytes = File.ReadAllBytes(Path.Combine(fixtures, "jceks", "secrets.jceks"));
            foreach (var length in new[] { 4, 11, 60, bytes.Length / 2, bytes.Length - 21 })
            {
                var cut = Path.Combine(tmp, "cut.jceks");
                File.WriteAllBytes(cut, bytes[..length]);
                var finding = CertStoreScanner.ScanDirectory(cut).Findings.Single();
                Assert(finding.Evidence["kind"]!.GetValue<string>() == "cert_or_keystore_file", $"a store cut to {length} bytes must be listed as unreadable");
            }
        });
    }

    private static void TestCertificateClassification()
    {
        const string mlDsa = "2.16.840.1.101.3.4.3.18", rsaKey = "1.2.840.113549.1.1.1";
        PqcStatus Status(string sig, string key) =>
            CertificateAlgorithms.Status(CertificateAlgorithms.SignatureName(sig), CertificateAlgorithms.KeyName(key));
        Assert(Status(mlDsa, mlDsa) == PqcStatus.Resistant, "ML-DSA certificate should be resistant");
        Assert(Status(mlDsa, rsaKey) == PqcStatus.Vulnerable, "RSA key under an ML-DSA CA is vulnerable");
        Assert(Status("1.3.101.112", "1.3.101.112") == PqcStatus.Vulnerable, "Ed25519 is vulnerable");
        Assert(Status("1.2.840.113549.1.9.16.3.17", "1.2.840.113549.1.9.16.3.17") == PqcStatus.Resistant, "HSS-LMS should be resistant");
        Assert(Status("1.3.6.1.5.5.7.6.34", "1.3.6.1.5.5.7.6.34") == PqcStatus.Resistant, "XMSS should be resistant");
        Assert(Status("1.2.156.10197.1.501", "1.2.156.10197.1.301") == PqcStatus.Vulnerable, "SM2-with-SM3 should be vulnerable");
        Assert(CertificateAlgorithms.NonNistCurveName("1.3.132.0.10") == "secp256k1", "secp256k1 OID should resolve");
        Assert(CertificateAlgorithms.KeyAlgorithm("EC", 256, "secp256k1") == "ECDSA-secp256k1", "non-NIST curve name should format as ECDSA-secp256k1");
        WithTempDir(tmp =>
        {
            using var cert = SelfSigned("weak.example", 1024);
            File.WriteAllText(Path.Combine(tmp, "weak.pem"), cert.ExportCertificatePem());
            File.WriteAllBytes(Path.Combine(tmp, "weak.cer"), cert.RawData);
            File.WriteAllBytes(Path.Combine(tmp, "weak.p7b"), new X509Certificate2Collection(cert).Export(X509ContentType.Pkcs7)!);
            File.WriteAllText(Path.Combine(tmp, "key.pem"), "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n");
            var scan = CertStoreScanner.ScanDirectory(tmp);
            Assert(scan.ErrorMessage == null && scan.Findings.Count == 3, $"PEM, DER and PKCS#7 should parse ({scan.Findings.Count}, {scan.ErrorMessage})");
            var ws = BoabWorkspace.Init(Path.Combine(tmp, "ws"));
            Dedup.PromoteIntoWorkspace(ws, scan);
            var asset = BoabWorkspace.LoadInventory(ws).Single();
            Assert(asset.AlgorithmName == "sha256WithRSAEncryption" && Scoring.AlgoVulnScore(asset) == 10, "RSA-1024 certificate should be classically broken");

            // Multiple malformed certificate files should all be reported instead of overwriting earlier errors.
            var badDir = Directory.CreateDirectory(Path.Combine(tmp, "bad")).FullName;
            File.WriteAllText(Path.Combine(badDir, "a.pem"), "not a cert");
            File.WriteAllText(Path.Combine(badDir, "b.pem"), "also not a cert");
            var badScan = CertStoreScanner.ScanDirectory(badDir);
            var reported = badScan.Config["collection_errors"]?.ToJsonString() ?? "";
            Assert(badScan.ErrorMessage?.Contains("2 errors") == true && reported.Contains("a.pem") && reported.Contains("b.pem"),
                $"expected both broken cert files to be reported, got: {reported}");
        });
    }

    /// <summary>The Rust and PowerShell suites check the same file.</summary>
    private static void TestCryptoCalls(string repoRoot) => WithTempDir(tmp =>
    {
        var cases = File.ReadAllLines(Path.Combine(repoRoot, "tests", "fixtures", "crypto-calls.txt")).Where(l => !l.StartsWith('#')).Select(l => l.Split('|', 2)).ToList();
        foreach (var (n, line) in cases.Index()) File.WriteAllText(Path.Combine(tmp, $"{n:D3}.txt"), line[1] + "\n");
        var found = CodebaseScanner.ScanDirectory(tmp).Findings.ToLookup(f => f.SourceLocation.Split('.')[0], f => f.Evidence["algorithm_name"]!.GetValue<string>());
        foreach (var (n, line) in cases.Index())
        {
            var (algorithm, names) = (line[0].Trim(), found[$"{n:D3}"].ToList());
            Assert(algorithm.Length == 0 ? names.Count == 0 : names.Any(f => f == algorithm || f.StartsWith(algorithm + "-", StringComparison.Ordinal)), $"{string.Join('|', line)}: found {string.Join(", ", names)}");
        }
    });

    /// <summary>
    /// The Rust and PowerShell suites check the same files. The lock files are kept in one text file because GitHub
    /// reports real ones as dependencies of this project.
    /// </summary>
    private static void TestLibraryVersions(string repoRoot) => WithTempDir(tmp =>
    {
        var code = Path.Combine(tmp, "code");
        foreach (var section in File.ReadAllText(Path.Combine(repoRoot, "tests", "fixtures", "library-versions.txt")).Split("### ").Skip(1))
        {
            var parts = section.Split('\n', 2);
            var path = Path.Combine(code, parts[0].Trim());
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, parts[1]);
        }
        var ws = BoabWorkspace.Init(Path.Combine(tmp, "ws"));
        Dedup.PromoteIntoWorkspace(ws, CodebaseScanner.ScanDirectory(code));
        var found = BoabWorkspace.LoadInventory(ws).Where(a => a.ParameterSet.ContainsKey("library_version")).ToDictionary(a => a.ParameterSet["local_key"]!.GetValue<string>());
        var golden = JsonNode.Parse(File.ReadAllText(Path.Combine(repoRoot, "tests", "fixtures", "library-versions.golden.json")))!.AsArray();
        Assert(found.Count == golden.Count, $"expected {golden.Count} library versions, got {found.Count}");
        foreach (var expected in golden)
        {
            var asset = found[expected!["parameter_set"]!["local_key"]!.GetValue<string>()];
            asset.ParameterSet.Remove("occurrence_key");
            asset.ParameterSet.Remove("scan_target");
            Assert(JsonNode.DeepEquals(expected["parameter_set"], asset.ParameterSet), $"{expected["name"]}: {asset.ParameterSet.ToJsonString()}");
            Assert(asset.Name == expected["name"]!.GetValue<string>() && asset.PqcStatus.WireName() == expected["pqc_status"]!.GetValue<string>(), $"{asset.Name}: {asset.PqcStatus}");
        }
    });

    /// <summary>The Rust and PowerShell suites check the same file.</summary>
    private static void TestMarkdown(string repoRoot) => WithTempDir(tmp =>
    {
        File.Copy(Path.Combine(repoRoot, "tests", "fixtures", "prose.md"), Path.Combine(tmp, "README.md"));
        var found = CodebaseScanner.ScanDirectory(tmp).Findings.Select(f => $"{f.Evidence["line"]} {f.Evidence["algorithm_name"]}").Order(StringComparer.Ordinal);
        Assert(string.Join(", ", found) == "13 SHA-1, 17 DH, 19 RC4, 23 3DES, 25 DSA, 33 Ed25519, 7 RSA", string.Join(", ", found));
    });

    /// <summary>The Rust and PowerShell suites check the same file.</summary>
    private static void TestKeySizes(string repoRoot) => WithTempDir(tmp =>
    {
        var cases = File.ReadAllLines(Path.Combine(repoRoot, "tests", "fixtures", "key-sizes.txt")).Where(l => !l.StartsWith('#')).Select(l => l.Split('|', 3).Select(p => p.Trim()).ToArray()).ToList();
        foreach (var (n, line) in cases.Index()) File.WriteAllText(Path.Combine(tmp, $"{n:D3}.txt"), line[2].Replace("\\n", "\n") + "\n");
        var found = CodebaseScanner.ScanDirectory(tmp).Findings.ToLookup(f => f.SourceLocation.Split('.')[0]);
        foreach (var (n, line) in cases.Index())
        {
            var sizes = found[$"{n:D3}"].Where(f => f.Evidence["algorithm_name"]!.GetValue<string>() == line[0]).Select(f => f.Evidence["parameter_set"]!["key_size_bits"]?.ToString()).ToList();
            Assert(sizes.Count > 0 && sizes.All(s => s == line[1]), $"{string.Join('|', line)}: found {string.Join(", ", sizes.Select(s => s ?? "none"))}");
        }
    });

    /// <summary>The Rust and PowerShell suites check the same file.</summary>
    private static void TestCryptoImports(string repoRoot) => WithTempDir(tmp =>
    {
        var cases = File.ReadAllLines(Path.Combine(repoRoot, "tests", "fixtures", "crypto-imports.txt")).Where(l => !l.StartsWith('#')).Select(l => l.Split('|', 3).Select(p => p.Trim()).ToArray()).ToList();
        foreach (var (n, line) in cases.Index()) File.WriteAllText(Path.Combine(tmp, $"{n:D3}.{line[0]}"), line[2] + "\n");
        var found = CodebaseScanner.ScanDirectory(tmp).Findings.Where(f => f.Evidence["library_name"] is not null).ToLookup(f => f.SourceLocation.Split('.')[0], f => f.Evidence["library_name"]!.GetValue<string>());
        foreach (var (n, line) in cases.Index())
            Assert(string.Join(",", found[$"{n:D3}"]) == line[1], $"{string.Join(" | ", line)}: found {string.Join(", ", found[$"{n:D3}"])}");
    });

    private static void TestCodebaseHygiene() => WithTempDir(tmp =>
    {
        // Tens of thousands of matches used to end the scan and leave later folders out of the inventory.
        var large = Path.Combine(tmp, "large");
        foreach (var folder in new[] { "aa", "zz" }) Directory.CreateDirectory(Path.Combine(large, folder));
        File.WriteAllText(Path.Combine(large, "aa", "big.py"), string.Concat(Enumerable.Repeat("md5\n", 17_000)));
        File.WriteAllText(Path.Combine(large, "zz", "last.py"), "'RC4'\n'RC4'\nmd5\n");
        var huge = CodebaseScanner.ScanDirectory(large);
        Assert(huge.Findings.Count == 16_384 + 2 && huge.Findings.Count(f => f.SourceLocation.Contains("last.py")) == 2, $"{huge.Findings.Count} findings in a large scan");
        Assert(huge.ErrorMessage is null && huge.Config["omitted_findings"]!.GetValue<int>() == 617, "a large scan is complete, with some uses not listed");
        Directory.Delete(large, recursive: true);

        Directory.CreateDirectory(Path.Combine(tmp, "tests"));
        File.WriteAllText(Path.Combine(tmp, "a.py"), "MD5\n");
        File.WriteAllText(Path.Combine(tmp, "gen.py"), "MD5\n");
        File.WriteAllText(Path.Combine(tmp, "tests", "t.py"), "MD5\n");
        File.WriteAllText(Path.Combine(tmp, "k.json"), "{\"key\":\"-----BEGIN PRIVATE KEY-----SECRET-----END PRIVATE KEY-----\",\"hash\":\"MD5\"}\n");
        if (!OperatingSystem.IsWindows()) Directory.CreateSymbolicLink(Path.Combine(tmp, "loop"), tmp);
        var all = CodebaseScanner.ScanDirectory(tmp);
        Assert(all.Findings.Count == 4, $"expected 4 findings, got {all.Findings.Count}");
        Assert(!JsonSerializer.Serialize(all, BoabJson.Options).Contains("SECRET"), "private key text was stored in a snippet");
        var some = CodebaseScanner.ScanDirectory(tmp, null, ["gen*.py", "tests/", "k.json"]);
        Assert(some.Findings.Single().SourceLocation == "a.py:1", "excludes should match files and directories");
        Assert(CodebaseScanner.ScanDirectory(Path.Combine(tmp, "a.py")).Findings.Count == 1, "a single file should scan");
    });

    private static void TestWorkspaceIntegrity() => WithTempDir(tmp =>
    {
        var ws = BoabWorkspace.Init(Path.Combine(tmp, "ws"));
        var src = Directory.CreateDirectory(Path.Combine(tmp, "caf\u00e9")).FullName;
        for (int i = 0; i < 12; i++) File.WriteAllText(Path.Combine(src, $"f{i}.py"), "RC4\n");
        Parallel.For(0, 12, i => Dedup.PromoteIntoWorkspace(ws, CodebaseScanner.ScanDirectory(Path.Combine(src, $"f{i}.py"))));
        var inventory = BoabWorkspace.LoadInventory(ws);
        Assert(inventory.Count == 12, $"concurrent scans lost updates ({inventory.Count} of 12)");
        // Rust measures the target in UTF-8 bytes.
        var ps = inventory[0].ParameterSet;
        var collector = JsonSerializer.Deserialize<Guid>(File.ReadAllText(ws.CollectorIdPath));
        var target = $"{collector}/{ps["scan_target"]}";
        Assert(ps["occurrence_key"]!.ToString().StartsWith($"codebase:{System.Text.Encoding.UTF8.GetByteCount(target)}:"), "occurrence key length must be in bytes");

        // An interrupted commit from another edition is finished by the next lock holder.
        var scanId = BoabWorkspace.ListScans(ws)[0].Id;
        var scanText = File.ReadAllText(Path.Combine(ws.ScansDir, $"{scanId}.json"));
        File.WriteAllText(Path.Combine(ws.BoabDir, "pending.json"), $"{{\"scan\":{scanText},\"inventory\":[],\"observations\":{File.ReadAllText(ws.ObservationsPath)}}}");
        using (BoabWorkspace.Lock(ws)) { }
        Assert(BoabWorkspace.LoadInventory(ws).Count == 0 && !File.Exists(Path.Combine(ws.BoabDir, "pending.json")), "journal was not replayed");

        var again = JsonSerializer.Deserialize<Scan>(scanText, BoabJson.Options)!;
        Assert(Dedup.PromoteIntoWorkspace(ws, again, local: false) == 0, "re-import should be a no-op");
        again.Findings.Clear();
        try { Dedup.PromoteIntoWorkspace(ws, again, local: false); Assert(false, "conflicting evidence was accepted"); }
        catch (InvalidOperationException ex) { Assert(ex.Message.Contains("conflicting"), ex.Message); }
    });

    private static async Task TestCliStrictnessAsync()
    {
        var tmp = MakeTempDir();
        try
        {
            Task<int> Cli(params string[] args) => Boab.Program.RunAsync(["--workspace", tmp, .. args]);
            async Task Rejects(string expected, params string[] args)
            {
                try { await Cli(args); }
                catch (InvalidOperationException ex) when (ex.Message.Contains(expected)) { return; }
                throw new Exception($"`{string.Join(' ', args)}` should fail with '{expected}'");
            }
            await Cli("init");
            await Rejects("unexpected option", "inventory", "list", "--teir", "1");
            await Rejects("expected 1 to 4", "inventory", "list", "--tier", "9");
            await Rejects("unknown pqc_status", "inventory", "list", "--pqc-status", "wat");
            await Rejects("needs a value", "status", "--format");
            await Rejects("snapshot label", "snapshot", "save", "../../evil");
            await Rejects("must not be empty", "system", "add", "--name", " ");
            await Rejects("invalid rate limit", "scan", "tls", "127.0.0.1:1", "--rate-limit", "1/hour");
            Assert(await Cli("scan", "tls", "127.0.0.1:1", "--timeout-seconds", "2") == 1, "a failed TLS scan must exit 1");
            await Cli("system", "add", "--name", "Gone");
            File.WriteAllText(Path.Combine(tmp, "a.py"), "MD5\n");
            await Cli("scan", "codebase", Path.Combine(tmp, "a.py"), "--system", "Gone");
            await Cli("system", "delete", "Gone");
            Assert(BoabWorkspace.LoadInventory(BoabWorkspace.Open(tmp)).Single().SystemId == null, "deleted system left a dangling link");
        }
        finally { Directory.Delete(tmp, true); }
    }

    /// <summary>Child process: serve one TLS connection with a self-signed certificate.</summary>
    private static async Task<int> ServeUntrustedTlsAsync()
    {
        using var ephemeral = SelfSigned("localhost");
        using var cert = X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pkcs12), null);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        Console.WriteLine(((IPEndPoint)listener.LocalEndpoint).Port);
        using var client = await listener.AcceptTcpClientAsync();
        using var ssl = new SslStream(client.GetStream());
        await ssl.AuthenticateAsServerAsync(cert);
        await ssl.ReadAsync(new byte[1]);
        return 0;
    }

    private static async Task TestTlsUntrustedAsync()
    {
        // A separate server process, as in real use. The timeout is generous because the first
        // handshake of a new process can be slow on a busy machine.
        using var server = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Environment.ProcessPath!, ["--serve-untrusted-tls"])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true
        })!;
        Scan scan;
        try
        {
            var port = await server.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(30));
            scan = (await TlsScanner.ScanTargetsAsync([$"localhost:{port}"], new TlsScanOptions { TimeoutSeconds = 60 })).Single();
        }
        finally { server.Kill(); }
        Assert(scan.Status == ScanStatus.Completed, $"untrusted endpoint should be recorded: {scan.ErrorMessage}");
        Assert(scan.Findings[0].Evidence["certificate_trusted"]!.GetValue<bool>() == false, "self-signed certificate must be marked untrusted");
        Assert(scan.Findings.Any(f => f.Evidence["kind"]!.ToString() == "tls_certificate"), "certificate missing");
    }

    private static void TestPqcProbeConsistency() => WithTempDir(tmp =>
    {
        var ws = BoabWorkspace.Init(tmp);
        Assert(File.ReadAllText(ws.ConfigPath).Contains("probe_pqc = false"), "a new workspace should list probe_pqc");
        var cfg = BoabWorkspace.LoadConfig(ws);
        BoabWorkspace.SetConfigValue(cfg, "scanner.probe_pqc", "true");
        BoabWorkspace.SaveConfig(ws, cfg);
        Assert(BoabWorkspace.GetConfigValue(BoabWorkspace.LoadConfig(ws), "scanner.probe_pqc") == "true", "probe_pqc must survive a round trip");
        // Files from before this setting existed leave it off.
        File.WriteAllText(ws.ConfigPath, "schema_version = 1\n[scanner]\nair_gapped = true\n");
        Assert(!BoabWorkspace.LoadConfig(ws).ProbePqc, "probe_pqc must default to false");

        static SnapshotAsset Endpoint(PqcStatus status, string? probe, int tier = 3, int vulnerability = 5) =>
            new("endpoint", Guid.Empty, "example.com:443", AssetType.ProtocolEndpoint, "X25519", status, MigrationStatus.NotStarted, null, 5.0, tier, vulnerability, probe);
        var live = Snapshots.BuildLive(ws, "live");
        AssetChange Change(SnapshotAsset from, SnapshotAsset to) => Snapshots.Diff(live with { Assets = [from] }, live with { Assets = [to] }).Changed.Single();
        var supported = Endpoint(PqcStatus.Hybrid, "supported");
        foreach (var probe in new[] { null, "inconclusive" })
            Assert(Change(supported, Endpoint(PqcStatus.Vulnerable, probe, tier: 2)) is { Regression: false, ProbeMissing: true }, $"probe '{probe}' must not count as a regression");
        Assert(Change(supported, Endpoint(PqcStatus.Vulnerable, "not_supported")).Regression, "a refusal is a regression");
        Assert(Change(Endpoint(PqcStatus.Hybrid, null), Endpoint(PqcStatus.Vulnerable, null)).Regression, "other status drops are regressions");
        Assert(Change(Endpoint(PqcStatus.Vulnerable, null), Endpoint(PqcStatus.Vulnerable, null, tier: 2)).Regression, "a more urgent tier is a regression");
        Assert(Change(supported, Endpoint(PqcStatus.Hybrid, null, tier: 4, vulnerability: 10)).Regression, "newly broken is a regression, probe or not");
        Assert(!Change(Endpoint(PqcStatus.Vulnerable, null), Endpoint(PqcStatus.Hybrid, null, tier: 4)).Regression, "an improvement is not a regression");
    });

    private static void TestPqcProbeReplies()
    {
        static byte[] HelloRetry(int group, int sessionLength) =>
        [
            2, 0, 0, 0, 0x03, 0x03,
            .. Convert.FromHexString("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"),
            (byte)sessionLength, .. new byte[sessionLength], 0x13, 0x02, 0, 0, 12,
            0x00, 0x2B, 0, 2, 0x03, 0x04, 0x00, 0x33, 0, 2, (byte)(group >> 8), (byte)group
        ];
        foreach (var sessionLength in new[] { 0, 32 })
            Assert(TlsScanner.ClassifyPqcProbeReply(22, HelloRetry(0x11EC, sessionLength)) == new TlsScanner.PqcProbe("supported", 0x11EC), "X25519MLKEM768 retry must prove support");
        Assert(TlsScanner.ClassifyPqcProbeReply(22, HelloRetry(0x001D, 0)).Outcome == "inconclusive", "a group that was not offered proves nothing");
        foreach (byte alert in new byte[] { 40, 70, 71 })
            Assert(TlsScanner.ClassifyPqcProbeReply(21, [2, alert]).Outcome == "not_supported", $"alert {alert} means not supported");
        Assert(TlsScanner.ClassifyPqcProbeReply(21, [2, 80]).Outcome == "inconclusive", "internal_error proves nothing");
        var full = HelloRetry(0x11EC, 32);
        for (var end = 0; end < full.Length; end++)
            Assert(TlsScanner.ClassifyPqcProbeReply(22, full.AsSpan(0, end)).Outcome == "inconclusive", $"truncated reply ({end} bytes) must be inconclusive");
    }

    /// <summary>Replays the server side that every edition's tests share.</summary>
    private static async Task TestStartTls(string repoRoot)
    {
        var fixture = JsonNode.Parse(File.ReadAllText(Path.Combine(repoRoot, "tests", "fixtures", "starttls.json")))!;
        foreach (var c in fixture["targets"]!.AsArray())
            Assert(StartTls.SplitTarget((string)c!["target"]!) == ((string)c["address"]!, (string?)c["protocol"]), $"wrong protocol for {c}");
        foreach (var c in fixture["conversations"]!.AsArray())
        {
            using var listener = new TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();
            using var client = new TcpClient();
            await client.ConnectAsync((System.Net.IPEndPoint)listener.LocalEndpoint);
            using var server = await listener.AcceptTcpClientAsync();
            var peer = server.GetStream(); // not available once the sending side is shut
            await peer.WriteAsync(System.Text.Encoding.Latin1.GetBytes((string)c!["reply"]!));
            server.Client.Shutdown(SocketShutdown.Send);
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var result = "ok";
            try { await StartTls.NegotiateAsync((string)c["protocol"]!, client.GetStream(), limit.Token); }
            catch (InvalidOperationException ex) { result = ex.Message; }
            Assert(result == (string)c["result"]!, $"got '{result}' for {c}");
            if (result == "ok") Assert(client.GetStream().ReadByte() == 22, $"TLS byte lost: {c}");
            var sent = new byte[((string)c["sent"]!).Length];
            await peer.ReadExactlyAsync(sent, limit.Token);
            Assert(System.Text.Encoding.Latin1.GetString(sent) == (string)c["sent"]! && server.Available == 0, $"sent something else for {c}");
        }
        var pasted = "";
        try { await TlsScanner.ScanTargetsAsync(["postgres://app:hunter2@db.example:5432"], new TlsScanOptions()); }
        catch (InvalidOperationException ex) { pasted = ex.Message; }
        Assert(pasted.Contains("without a user name or password") && !pasted.Contains("hunter2"), "a pasted database URL must be refused without repeating it");
        Assert(TlsScanner.ActiveTargets(["https://a/x", "a", "A:443"], []).Count == 1, "a URL must not make a second endpoint");
        Assert(TlsScanner.ActiveTargets(["postgres://a:6432", "a:6432", "smtp://b:2525"], ["b:2525"]).SequenceEqual(["postgres://a:6432"]), "a prefix must not make a second endpoint");
    }

    /// <summary>Answers one connection per reply, in order. A null reply reads the request and never answers.</summary>
    private static (string Url, List<string> Requests) MockServer(params string?[] replies)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var requests = new List<string>();
        _ = Task.Run(async () =>
        {
            var open = new List<TcpClient>();
            foreach (var reply in replies)
            {
                var client = await listener.AcceptTcpClientAsync();
                var stream = client.GetStream();
                var seen = "";
                var chunk = new byte[65536];
                for (int read; (read = await stream.ReadAsync(chunk)) > 0;)
                {
                    seen += Encoding.UTF8.GetString(chunk, 0, read);
                    var head = seen.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                    if (head < 0) continue;
                    var length = seen[..head].Split("\r\n").Where(l => l.StartsWith("Content-Length: ", StringComparison.OrdinalIgnoreCase)).Select(l => int.Parse(l[16..])).FirstOrDefault();
                    if (seen.Length >= head + 4 + length) break;
                }
                lock (requests) requests.Add(seen);
                if (reply is null) { open.Add(client); continue; }
                await stream.WriteAsync(Encoding.UTF8.GetBytes(reply));
                client.Dispose();
            }
        });
        return ($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/ingest/cbom", requests);
    }

    private static async Task TestPushAsync()
    {
        const string Token = "tok-secret-0d6f1c2a9b", Cbom = "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"version\":1,\"components\":[]}";
        static string Reply(string status, string body = "", string header = "") => $"HTTP/1.1 {status}\r\nContent-Length: {body.Length}\r\nConnection: close\r\n{header}\r\n{body}";
        var tmp = MakeTempDir();
        var (stdout, stderr) = (Console.Out, Console.Error);
        try
        {
            var file = Path.Combine(tmp, "bom.cdx.json");
            File.WriteAllText(file, Cbom);
            async Task<(string Out, string Error)> Push(string url, params string[] extra)
            {
                using var output = new StringWriter();
                using var errors = new StringWriter();
                Console.SetOut(output);
                Console.SetError(errors);
                var error = "";
                try { await Boab.Program.RunAsync(["push", "--file", file, "--url", url, "--token", Token, "--insecure", "--retry-delay-ms", "10", .. extra]); }
                catch (InvalidOperationException ex) { error = ex.Message; }
                finally { Console.SetOut(stdout); Console.SetError(stderr); }
                Assert(!(output.ToString() + errors + error).Contains(Token), "the token was printed");
                return (output.ToString().Trim(), error);
            }

            var (url, requests) = MockServer(Reply("201 Created", "", "X-Request-Id: req-7f3a\r\n"));
            var sent = await Push(url + "?key=a%2Fb", "--run-id", "pipeline-42", "--header", "X-Query: a=1&b=2");
            Assert(sent == ("pushed CBOM: HTTP 201 Created, request id req-7f3a", ""), $"unexpected result: {sent}");
            Assert(requests[0].StartsWith("POST /ingest/cbom?key=a%2Fb HTTP/1.1\r\n", StringComparison.Ordinal) && requests[0].EndsWith("\r\n\r\n" + Cbom, StringComparison.Ordinal), "the request line or body is wrong");
            foreach (var line in new[] { $"Authorization: Bearer {Token}", "Content-Type: application/vnd.cyclonedx+json; version=1.6", "Accept: application/json", "X-Boab-Run-Id: pipeline-42", "X-Query: a=1&b=2" })
                Assert(requests[0].Contains($"\r\n{line}\r\n", StringComparison.Ordinal), $"missing header: {line}");

            // Redirects and client errors are final, and an echoed token is hidden.
            foreach (var status in new[] { "302 Found", "401 Unauthorized" })
            {
                (url, requests) = MockServer(Reply(status, $"bad token {Token}", "Location: http://127.0.0.1:1/\r\n"), Reply("201 Created"));
                sent = await Push(url);
                Assert(sent.Error == $"push to {url} rejected: HTTP {status}: bad token [REDACTED]", $"unexpected error: {sent.Error}");
                Assert(requests.Count == 1, "a final status was retried");
            }

            (url, requests) = MockServer(Reply("503 Service Unavailable"), Reply("200 OK", "{\"requestId\":\"req-2\"}"));
            sent = await Push(url);
            Assert(sent.Out == "pushed CBOM: HTTP 200 OK, request id req-2 (after 2 attempts)", $"unexpected output: {sent.Out}");
            var keys = requests.Select(r => r.Split("\r\n").Single(l => l.StartsWith("Idempotency-Key: ", StringComparison.Ordinal))).Distinct().ToList();
            Assert(requests.Count == 2 && keys.Count == 1, "a retry must reuse the idempotency key");

            (url, _) = MockServer(null, null);
            sent = await Push(url, "--retries", "1", "--push-timeout-seconds", "1");
            Assert(sent.Error == $"push to {url} failed after 2 attempt(s): request timed out after 1s", $"unexpected error: {sent.Error}");

            foreach (var (args, expected) in new (string[], string)[]
            {
                (["--url", "http://127.0.0.1:9/x?key=s3cret"], "refusing to push over plain HTTP to http://127.0.0.1:9/x; use https:// or pass --insecure"),
                ([], "no push URL configured; pass --url or set BOAB_PUSH_URL"),
                (["--url", "https://user:pw@example.com"], "push URL must not contain credentials; use --token or BOAB_PUSH_TOKEN"),
                (["--url", "https://example.com:0"], "invalid host or port in push URL"),
                (["--url", "https://example.com", "--header", "Authorization=x"], "header Authorization is set by boab and cannot be overridden with --header"),
                (["--url", "https://example.com", "--header", "X-A=1\r\nX-B: 2"], "header X-A has a value with invalid control characters"),
                (["--url", "https://example.com", "--token", "a\nb"], "push token contains control characters; check BOAB_PUSH_TOKEN or --token")
            })
            {
                var error = "";
                try { await Boab.Program.RunAsync(["push", "--file", file, .. args]); }
                catch (InvalidOperationException ex) { error = ex.Message; }
                Assert(error == expected, $"expected '{expected}', got '{error}'");
            }

            File.WriteAllText(file, "{}");
            Assert((await Push("http://127.0.0.1:9/")).Error == "CBOM must have \"bomFormat\": \"CycloneDX\"", "a file that is not a CBOM must be refused");
        }
        finally
        {
            Console.SetOut(stdout);
            Console.SetError(stderr);
            Directory.Delete(tmp, true);
        }
    }

    /// <summary>Windows PowerShell's `>` writes UTF-16, and some editors add a byte order mark to UTF-8.</summary>
    private static void TestWindowsText(string repoRoot) => WithTempDir(tmp =>
    {
        var fixtures = Path.Combine(repoRoot, "tests", "fixtures");
        var file = Path.Combine(tmp, "input");
        var encodings = new Encoding[] { new UTF8Encoding(true), new UnicodeEncoding(false, true), new UnicodeEncoding(true, true) };
        foreach (var encoding in encodings)
        {
            File.WriteAllText(file, File.ReadAllText(Path.Combine(fixtures, "kms", "aws-list-keys.json")), encoding);
            Assert(KmsScanner.ScanFiles([file]).Findings.Count == 3, $"KMS export in {encoding.WebName} was misread");
            File.WriteAllText(file, File.ReadAllText(Path.Combine(fixtures, "keystores", "password.txt")), encoding);
            Assert(CertStoreScanner.ScanDirectory(Path.Combine(fixtures, "keystores"), file).ErrorMessage is null, $"password in {encoding.WebName} was misread");
            File.WriteAllText(file, "# office\r\nexample.com:443\r\n", encoding);
            Assert(TlsScanner.ReadTargetsFile(file) is ["example.com:443"], $"targets file in {encoding.WebName} was misread");
            File.WriteAllText(file, "[[target]]\nname = \"caf\u00e9\"\nkind = \"codebase\"\npath = \"src\"\n", encoding);
            Assert(Targets.Load(file) is [{ Name: "caf\u00e9" }], $"manifest in {encoding.WebName} was misread");
        }
        File.WriteAllBytes(file, [(byte)'c', 0xE9]);
        var rejected = false;
        try { TlsScanner.ReadTargetsFile(file); }
        catch (InvalidOperationException ex) { rejected = ex.Message.EndsWith("is not valid UTF-8 or UTF-16 text", StringComparison.Ordinal); }
        Assert(rejected, "undecodable text must be refused");
    });

    private static void TestConfigSettings() => WithTempDir(tmp =>
    {
        var ws = BoabWorkspace.Init(tmp);
        string Warnings(string config, string? manifest = null)
        {
            File.WriteAllText(ws.ConfigPath, config);
            var original = Console.Error;
            using var captured = new StringWriter();
            Console.SetError(captured);
            try
            {
                BoabWorkspace.LoadConfig(ws);
                if (manifest is not null)
                {
                    var path = Path.Combine(tmp, "boab.toml");
                    File.WriteAllText(path, manifest);
                    Targets.Load(path);
                }
            }
            finally { Console.SetError(original); }
            return captured.ToString();
        }

        // Comments, literal strings, dotted keys and whole-number weights are all valid TOML.
        Assert(Warnings("""
            scanner.air_gapped = false # the office network
            scanner.tls_timeout_seconds = 3_0
            scanner.default_rate_limit = '5/second' # quick
            [reporting]
            default_format = "json"
            [scoring]
            algo_vuln_weight = 1
            hndl_weight = 0.0
            data_sens_weight = 0
            sys_crit_weight = 0
            mig_diff_weight = 0
            """) == "", "a valid config must not warn");
        var cfg = BoabWorkspace.LoadConfig(ws);
        Assert(!cfg.AirGapped && cfg.TlsTimeoutSeconds == 30 && cfg.DefaultRateLimit == "5/second" && cfg.DefaultFormat == "json" && cfg.Scoring.AlgoVulnWeight == 1.0,
            "config values were misread");

        foreach (var bad in new[] { "[scanner]\nair_gapped = \"false\"\n", "[scanner]\ntls_timeout_seconds = -1\n", "[scanner]\nair_gapped = maybe\n", "scanner = 1\n" })
        {
            var rejected = false;
            try { Warnings(bad); }
            catch (InvalidOperationException ex) { rejected = ex.Message.Contains("config.toml", StringComparison.Ordinal); }
            Assert(rejected, $"invalid config accepted: {bad}");
        }

        var text = Warnings("[scanner]\nprobe_pcq = true\n",
            "[[target]]\nname = \"app\"\nkind = \"codebase\"\npath = \"src\"\nexlude = [\"gen\"]\nprobe_pqc = true\n\n[[targets]]\nname = \"lost\"\n");
        foreach (var expected in new[]
        {
            "boab.toml: ignored key `targets` (expected schema_version, target)",
            "boab.toml: ignored key `exlude` in codebase target 'app' (expected name, kind, system, path, include, exclude)",
            "boab.toml: ignored key `probe_pqc` in codebase target 'app' (expected ",
            "config.toml: ignored key `probe_pcq` in [scanner] (expected default_rate_limit, tls_timeout_seconds, air_gapped, probe_pqc)"
        })
            Assert(text.Contains(expected, StringComparison.Ordinal), $"missing warning: {expected}\n{text}");
        Assert(text.Split("ignored key").Length == 5, $"expected four warnings:\n{text}");
        Assert(Warnings("[scanner]\nprobe_pcq = true\n") == "", "a warning was repeated");
    });

    private static void TestToml() => WithTempDir(tmp =>
    {
        var file = Path.Combine(tmp, "boab.toml");
        List<ScanTarget> Load(string text)
        {
            File.WriteAllText(file, text);
            return Targets.Load(file);
        }
        var targets = Load(""""
            # comment
            schema_version = 1 # trailing
            [[target]]
            name = "a \"quoted\" \u00e9" # not "text"
            "kind" = 'codebase'
            path = 'C:\src\#1'
            exclude = [
              "x", # one
              'y',
            ]
            probe_pqc = false
            unknown = { a = [1, 2.5], b = 2026-01-01T00:00:00Z }

            [[ target ]]
            name = """
            multi \
               line"""
            kind = "tls"
            endpoints = ["a:443"]
            timeout_seconds = 1_5
            """");
        Assert(targets.Count == 2, "expected two targets");
        Assert(targets[0].Name == "a \"quoted\" \u00e9" && targets[0].Path == "C:\\src\\#1", "strings were read wrongly");
        Assert(targets[0].Exclude.SequenceEqual(["x", "y"]), "arrays may span lines and hold comments");
        Assert(targets[1].Name == "multi line" && targets[1].TimeoutSeconds == 15, "multi-line strings and digit separators");

        // Whatever the writer produces, the reader returns.
        var tricky = new ScanTarget { Name = "tab\\ \"q\" = # [x]", Kind = "tls", Endpoints = ["a'b:1", "line\nbreak:2"], System = "S\u007f", TimeoutSeconds = 3, ProbePqc = true };
        Targets.Save(file, [tricky]);
        Assert(JsonNode.DeepEquals(Targets.ToJson(Targets.Load(file)), Targets.ToJson([tricky])), "a saved target must read back unchanged");
        Targets.Save(file, []);
        Assert(Targets.Load(file).Count == 0, "an empty manifest must stay readable");

        const string Ok = "[[target]]\nname = \"a\"\nkind = \"codebase\"\npath = \"p\"\n";
        foreach (var (text, expected) in new[]
        {
            ("schema_version = 2\n" + Ok, "schema_version 2"),
            (Ok + "path = \"q\"\n", "line 5: duplicate key 'path'"),
            (Ok + "host = web01\n", "text needs quotes"),
            (Ok + "host = \"web01\n", "unterminated string"),
            (Ok + "host = \"a\" \"b\"\n", "line 5: unexpected"),
            (Ok + "exclude = \"x\"\n", "invalid exclude"),
            (Ok + "probe_pqc = \"yes\"\n", "invalid probe_pqc"),
            ("[target]\nname = \"a\"\n", "[[target]]"),
            ("[[target]]\nname = \"a\"\nkind = \"code\"\n", "unknown target kind"),
            ("[[target]]\nname = \"a\"\nkind = \"kms\"\n", "requires at least one entry"),
            ("[[target\n", "expected ']'")
        })
        {
            string? message = null;
            try { Load(text); }
            catch (InvalidOperationException ex) { message = ex.Message; }
            Assert(message?.Contains(expected) == true, $"expected an error with '{expected}', got: {message ?? "none"}");
        }
    });

    private static async Task TestScanTargetsAsync(string repoRoot)
    {
        var tmp = MakeTempDir();
        try
        {
            async Task<int> Cli(params string[] args) => await Boab.Program.RunAsync(["--workspace", tmp, .. args]);
            var ws = BoabWorkspace.Init(tmp);
            Directory.CreateDirectory(Path.Combine(tmp, "src"));
            File.WriteAllText(Path.Combine(tmp, "src", "a.py"), "MD5\n");
            Assert(await Cli("target", "add", "--name", "app", "--kind", "code", "--value", "./src") == 0, "target add failed");
            Assert(await Cli("target", "add", "--name", "edge", "--kind", "tls", "--value", "127.0.0.1:1", "--timeout-seconds", "2") == 0, "tls target add failed");
            Assert(await Cli("target", "add", "--name", "APP", "--kind", "codebase", "--value", "src", "--exclude", "x") == 0, "target update failed");
            var saved = Targets.Load(Path.Combine(ws.BoabDir, "targets.toml"));
            Assert(saved.Count == 2 && saved[0].Name == "APP" && saved[0].Exclude.Single() == "x", "adding the same name must update the target");

            // Relative paths in .boab/targets.toml are relative to the workspace, not to .boab.
            Assert(await Cli("scan", "run", "--dry-run") == 0, "dry run should find ./src");
            Assert(BoabWorkspace.LoadInventory(ws).Count == 0, "a dry run must not scan");
            Assert(await Cli("scan", "run", "--target", "app", "--snapshot", "first", "--report") == 0, "scan run failed");
            Assert(BoabWorkspace.LoadInventory(ws).Single().AlgorithmName == "MD5", "scan run should fill the inventory");
            Assert(Snapshots.Verify(Snapshots.Load(ws, "first")), "scan run should save a snapshot");
            foreach (var report in new[] { "report.json", "bom.cdx.json", "boab.sarif.json", "readiness.md", "readiness.html" })
                Assert(File.Exists(Path.Combine(ws.ReportsDir, report)), $"scan run --report should write {report}");

            // One failing target fails the run without stopping the others.
            Directory.Delete(Path.Combine(tmp, "src"), true);
            Directory.CreateDirectory(Path.Combine(tmp, "certs"));
            Assert(await Cli("target", "add", "--name", "certs", "--kind", "certs", "--value", "certs") == 0, "certs target add failed");
            Assert(await Cli("scan", "run") == 1, "a failed target must exit 1");
            Dictionary<string, bool> Outcomes() => JsonNode.Parse(File.ReadAllText(Path.Combine(ws.BoabDir, "run-failures.json")))!.AsObject()
                .ToDictionary(p => JsonSerializer.Deserialize<string[]>(p.Key)![1], p => p.Value!["failed"]!.GetValue<bool>());
            Assert(Outcomes() is { Count: 3 } o && o["APP"] && !o["certs"] && !o["edge"], "outcomes should mark only the target that recorded no scan");
            Assert(await Cli("target", "remove", "app") == 0 && !Outcomes().ContainsKey("APP"), "removing a target must forget its failure");

            foreach (var (expected, args) in new (string, string[])[]
            {
                ("no target named 'nope'", ["scan", "run", "--target", "nope"]),
                ("no scan target named 'nope'", ["target", "remove", "nope"]),
                ("exactly one --value", ["target", "add", "--name", "x", "--kind", "codebase"]),
                ("requires `endpoints`", ["target", "add", "--name", "x", "--kind", "tls"]),
                ("unknown target kind", ["target", "add", "--name", "x", "--kind", "wat", "--value", "y"]),
                ("expected 1 to 600", ["target", "add", "--name", "x", "--kind", "tls", "--value", "a:1", "--timeout-seconds", "601"])
            })
            {
                string? message = null;
                try { await Cli(args); }
                catch (InvalidOperationException ex) { message = ex.Message; }
                Assert(message?.Contains(expected) == true, $"expected '{expected}' from boab {string.Join(' ', args)}, got: {message ?? "none"}");
            }
            // The committed example works, once its system is registered.
            Assert(await Cli("system", "add", "--name", "Quickstart API") == 0, "system add failed");
            Assert(await Cli("scan", "run", "--file", Path.Combine(repoRoot, "examples", "quickstart", "boab.toml")) == 0, "the quickstart manifest should run");
            Assert(BoabWorkspace.LoadInventory(ws).Any(a => a.SystemId is not null), "targets should link their system");
            Assert(TlsScanner.ActiveTargets([" a:1", "a:1", "A:1", "", "b:2"], ["b:2"]).SequenceEqual(["a:1"]), "endpoints should be scanned once");
        }
        finally { Directory.Delete(tmp, true); }
    }

    /// <summary>Two-space indented JSON, as every edition writes it.</summary>
    private static string CanonicalText(JsonNode node) =>
        node.ToJsonString(new JsonSerializerOptions { WriteIndented = true, NewLine = "\n", Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }) + "\n";

    /// <summary>`.boab` files live in Git next to files other editions wrote, so saving must not reformat them.</summary>
    private static void TestStableFiles(string repoRoot) => WithTempDir(tmp =>
    {
        var ws = BoabWorkspace.Init(tmp);
        void Same(string path, string text, Action save)
        {
            File.WriteAllText(path, text);
            save();
            foreach (var (before, after) in text.Split('\n').Zip(File.ReadAllText(path).Split('\n')))
                Assert(before == after, $"{Path.GetFileName(path)} was reformatted: '{before}' became '{after}'");
            Assert(File.ReadAllText(path) == text, $"{Path.GetFileName(path)} changed length");
        }
        var inventory = File.ReadAllText(Path.Combine(repoRoot, "tests", "fixtures", "reports", "inventory.json")).ReplaceLineEndings("\n").TrimEnd();
        Same(ws.InventoryPath, inventory, () => BoabWorkspace.SaveInventory(ws, BoabWorkspace.LoadInventory(ws)));
        // As the Rust edition writes them.
        Same(ws.SystemsPath, """
            [
              {
                "id": "00000000-0000-4000-8000-0000000000aa",
                "name": "Café & \"Co\" <it's>",
                "description": "tab\there",
                "classification": "top_secret",
                "criticality": "essential",
                "is_soci": true,
                "expected_data_lifetime_years": 12,
                "created_at": "2026-12-27T15:41:22.391627Z"
              }
            ]
            """.ReplaceLineEndings("\n"), () => BoabWorkspace.SaveSystems(ws, BoabWorkspace.LoadSystems(ws)));
        var id = Guid.Parse("00000000-0000-4000-8000-0000000000bb");
        Same(Path.Combine(ws.PlansDir, $"{id}.json"), """
            {
              "id": "00000000-0000-4000-8000-0000000000bb",
              "name": "Plan",
              "milestone": "y2028",
              "generated_at": "2026-12-27T15:41:22Z",
              "items": [
                {
                  "id": "00000000-0000-4000-8000-0000000000cc",
                  "crypto_asset_id": "00000000-0000-4000-8000-000000000001",
                  "asset_name": "node:crypto",
                  "algorithm_name": "RSA+SHA1",
                  "triage_tier": 2,
                  "priority": 7.0,
                  "target_action": "Replace it",
                  "target_date": "+002028-06-01T00:00:00.000000000Z",
                  "assignee": null,
                  "notes": null,
                  "status": "in_progress"
                },
                {
                  "id": "00000000-0000-4000-8000-0000000000dd",
                  "crypto_asset_id": "00000000-0000-4000-8000-000000000002",
                  "asset_name": "b",
                  "algorithm_name": "RSA",
                  "triage_tier": 2,
                  "priority": 6.35,
                  "target_action": "Replace it",
                  "target_date": null,
                  "assignee": "Ops",
                  "notes": null,
                  "status": "pending"
                }
              ]
            }
            """.ReplaceLineEndings("\n"), () => BoabWorkspace.SavePlan(ws, BoabWorkspace.LoadPlan(ws, id)));
    });

    private static void TestHtmlEscaping() => WithTempDir(tmp =>
    {
        foreach (var (name, expected) in new (string, (string, string?))[]
        {
            ("/home/u/certs/a.pem|CN=x|y", ("a.pem", "CN=x|y")), ("C:\\certs\\b.crt", ("b.crt", null)), ("crypto/sha1", ("crypto/sha1", null)),
            ("/", ("/", null)), ("|", ("|", null)), ("|bar", ("|bar", null)), ("foo|", ("foo", null))
        })
            Assert(HtmlReport.DisplayName(name) == expected, $"display name of '{name}' is {HtmlReport.DisplayName(name)}");
        // Exact halves go to the even digit, as in the other editions.
        Assert(CanonicalJson.Fixed(6.25) == "6.2" && CanonicalJson.Fixed(18.75) == "18.8" && CanonicalJson.Fixed(0.125, 2) == "0.12" && CanonicalJson.Fixed(7) == "7.0", "rounding differs from the Rust edition");

        // Snapshot keys hold the folder a code finding was in.
        foreach (var (key, folder) in new[]
        {
            ("codebase:2:./:algo:md5:_:src", "src"), ("codebase:10:./payments:algo:md5:_:src", "payments/src"), ("codebase:10:./payments:lib:node:crypto:_", "payments"),
            ("codebase:4:./é:algo:rsa:2048:x", "é/x"), ("codebase:2:./:algo:md5:_:_", null), ("codebase:999:./:algo", null), ("codebase:x", null), ("cert:abc", null)
        })
            Assert(CodePlaces.FolderOfKey(key) == folder, $"folder of '{key}' is '{CodePlaces.FolderOfKey(key)}'");
        Assert(CodePlaces.Summary(["a:1", "a:2", "a:3", "a:4"]) == "a:1, a:2, a:3 (+1 more)", "long lists are shortened");

        var ws = BoabWorkspace.Init(tmp);
        const string Attack = "<img src=x onerror=\"alert('é')\">";
        var system = new BoabSystem { Name = Attack, IsSoci = true };
        BoabWorkspace.SaveSystems(ws, [system]);
        BoabWorkspace.SaveInventory(ws, [new CryptoAsset { Name = Attack, AlgorithmName = Attack, SystemId = system.Id, PqcStatus = PqcStatus.Vulnerable }]);
        Plans.Generate(ws, TargetMilestone.Y2030, Attack);
        VendorRegistry.SaveOverride(ws, new VendorEntry { Vendor = Attack, Product = Attack, PqcStatus = "hybrid", TargetDate = Attack, SourceUrl = "javascript:alert(1)", SourceNote = Attack });
        var html = HtmlReport.Render(ws);
        Assert(!html.Contains("<img") && html.Contains("&lt;img src=x onerror=&quot;alert(&#39;é&#39;)&quot;&gt;"), "workspace text is not escaped");
        Assert(!html.Contains("javascript:"), "a script URL became a link");
    });

    private static void TestReportGoldens(string repoRoot) => WithTempDir(tmp =>
    {
        // The Rust and PowerShell suites check the same file, so all editions stay in step.
        var fixtures = Path.Combine(repoRoot, "tests", "fixtures", "reports");
        var ws = BoabWorkspace.Init(tmp);
        File.Copy(Path.Combine(fixtures, "inventory.json"), ws.InventoryPath, overwrite: true);
        var path = Path.Combine(tmp, "bom.json");
        ReportWriters.WriteCbom(ws, path);
        var bom = JsonNode.Parse(File.ReadAllText(path))!;
        Assert(bom["metadata"]!["properties"]![0]!["value"]!.GetValue<string>() == "unassessed", "coverage is missing");
        // Code findings are listed line by line, so they need a scan.
        var codeScan = Path.Combine(ws.ScansDir, "00000000-0000-4000-8000-00000000c001.json");
        File.Copy(Path.Combine(fixtures, "code-scan.json"), codeScan);
        ReportWriters.WriteCbom(ws, path);
        bom = JsonNode.Parse(File.ReadAllText(path))!;
        var golden = JsonNode.Parse(File.ReadAllText(Path.Combine(fixtures, "cbom.golden.json")))!.AsArray();
        var actual = bom["components"]!.AsArray();
        Assert(actual.Count == golden.Count, $"expected {golden.Count} components, got {actual.Count}");
        foreach (var (expected, component) in golden.Zip(actual))
            Assert(JsonNode.DeepEquals(expected, component), $"component differs: {expected!.ToJsonString()} vs {component!.ToJsonString()}");

        ReportWriters.WriteSarif(ws, path);
        File.Delete(codeScan);
        var run = JsonNode.Parse(File.ReadAllText(path))!["runs"]![0]!;
        run["invocations"] = null;
        golden = JsonNode.Parse(File.ReadAllText(Path.Combine(fixtures, "sarif.golden.json")))!["results"]!.AsArray();
        actual = run["results"]!.AsArray();
        Assert(actual.Count == golden.Count, $"expected {golden.Count} SARIF results, got {actual.Count}");
        foreach (var (expected, result) in golden.Zip(actual))
            Assert(JsonNode.DeepEquals(expected, result), $"SARIF result differs: {expected!.ToJsonString()} vs {result!.ToJsonString()}");
        Assert(JsonNode.DeepEquals(JsonNode.Parse(File.ReadAllText(Path.Combine(fixtures, "sarif.golden.json"))), run), "SARIF run metadata differs");

        ReportWriters.WriteMarkdown(ws, path);
        var lines = File.ReadAllText(path).Split('\n').ToList();
        lines.RemoveAt(2); // when it was generated
        foreach (var (expected, line) in File.ReadAllText(Path.Combine(fixtures, "readiness.golden.md")).ReplaceLineEndings("\n").Split('\n').Zip(lines))
            Assert(expected == line, $"Markdown differs: '{expected}' vs '{line}'");

        // Everything but the stylesheet and when the report was generated.
        var page = HtmlReport.Render(ws);
        var (from, to) = (page.IndexOf("<style>\n", StringComparison.Ordinal), page.IndexOf("</style>\n", StringComparison.Ordinal));
        Assert(page[(from + 8)..to] == File.ReadAllText(Path.Combine(repoRoot, "assets", "report", "base.css")).ReplaceLineEndings("\n"), "HTML stylesheet differs");
        var html = (page[..from] + page[(to + 9)..]).Split('\n').Where(l => !l.Contains("Prepared ") && !l.StartsWith("<footer", StringComparison.Ordinal)).ToList();
        var wantedHtml = File.ReadAllText(Path.Combine(fixtures, "readiness.golden.html")).ReplaceLineEndings("\n").Split('\n');
        foreach (var (expected, line) in wantedHtml.Zip(html)) Assert(expected == line, $"HTML differs: '{expected}' vs '{line}'");
        Assert(wantedHtml.Length == html.Count, "HTML has a different number of lines");

        // The page behind the PDF: a TLS-only assessment, then the same scans beside a full inventory.
        var pdf = BoabWorkspace.Init(Path.Combine(tmp, "pdf"));
        foreach (var scan in JsonNode.Parse(File.ReadAllText(Path.Combine(fixtures, "tls-scans.json")))!.AsArray())
            File.WriteAllText(Path.Combine(pdf.ScansDir, $"{scan!["id"]}.json"), scan.ToJsonString());
        var printed = PdfReport.RenderHtml(pdf, new PdfOptions { Title = "Example & Co" });
        File.Copy(Path.Combine(fixtures, "inventory.json"), pdf.InventoryPath, overwrite: true);
        var code = new Scan { Name = "code", ScanType = ScanType.Codebase, Target = "/src", Status = ScanStatus.Completed };
        File.WriteAllText(Path.Combine(pdf.ScansDir, $"{code.Id}.json"), CanonicalJson.Of(code));
        printed += PdfReport.RenderHtml(pdf, new PdfOptions { Title = "Example & Co" });
        var pdfCss = File.ReadAllText(Path.Combine(repoRoot, "assets", "report", "pdf-base.css")).ReplaceLineEndings("\n");
        var pdfLines = printed.Replace(pdfCss, "").Split('\n').Where(l => !new[] { "@page{", "Prepared ", "data:image", " as of " }.Any(l.Contains)).ToList();
        var wantedPdf = File.ReadAllText(Path.Combine(fixtures, "pdf.golden.html")).ReplaceLineEndings("\n").Split('\n');
        foreach (var (expected, line) in wantedPdf.Zip(pdfLines)) Assert(expected == line, $"PDF page differs: '{expected}' vs '{line}'");
        Assert(wantedPdf.Length == pdfLines.Count, "PDF page has a different number of lines");

        // Compared as text because 32-bit priorities print differently as numbers.
        var checks = string.Concat(new[] { "nsa", "asd", "nist" }.Select(p => Guidance.RenderJson(Guidance.Check(ws, p))));
        var wanted = JsonNode.Parse(File.ReadAllText(Path.Combine(fixtures, "check.golden.json")))!.AsArray();
        Assert(string.Concat(wanted.Select(w => CanonicalText(w!))) == checks, "check differs from the Rust edition");

        // What to use instead of each algorithm found in code.
        var advice = JsonNode.Parse(File.ReadAllText(Path.Combine(repoRoot, "tests", "fixtures", "code-advice.json")))!.AsArray();
        var subjects = advice.Select(row => new CryptoAsset
        {
            AssetType = AssetType.Algorithm,
            AlgorithmName = (string)row!["name"]!,
            Name = (string)row["name"]!,
            Primitive = Enum.Parse<Primitive>(((string)row["primitive"]!).Replace("_", ""), ignoreCase: true),
            PqcStatus = Enum.Parse<PqcStatus>((string)row["status"]!, ignoreCase: true),
            ParameterSet = new JsonObject { ["key_size_bits"] = row["bits"]?.DeepClone() }
        }).ToList();
        BoabWorkspace.SaveInventory(ws, subjects);
        foreach (var profile in new[] { "nsa-pqc-2026", "asd-pqc", "nist-ir-8547" })
        {
            var items = Guidance.Check(ws, profile).Actions.SelectMany(a => a.Items).ToDictionary(i => i.Asset.Id);
            foreach (var (row, subject) in advice.Zip(subjects))
            {
                var (item, want) = (items[subject.Id], row!["advice"]![profile]!);
                Assert(item.Recommendation == (string)want["recommendation"]! && item.Severity.ToString().ToLowerInvariant() == (string)want["severity"]!
                    && item.Controls.SequenceEqual(want["controls"]!.AsArray().Select(c => (string)c!)), $"{profile} advice for {subject.AlgorithmName} differs: {item.Severity} {item.Recommendation} {string.Join(", ", item.Controls)}");
            }
        }
    });

    private static async Task TestQuickstartAsync(string repoRoot)
    {
        var tmp = MakeTempDir();
        var original = Console.Out;
        async Task<string> Boab(params string[] args)
        {
            using var output = new StringWriter();
            Console.SetOut(output);
            try { Assert(await global::Boab.Program.RunAsync(["--workspace", tmp, .. args]) == 0, $"{string.Join(' ', args)} failed: {output}"); }
            finally { Console.SetOut(original); }
            return output.ToString();
        }
        async Task Fails(string message, params string[] args)
        {
            var problem = "";
            try { await Boab(args); }
            catch (InvalidOperationException ex) { problem = ex.Message; }
            Assert(problem.Contains(message, StringComparison.Ordinal), $"expected '{message}', got '{problem}'");
        }
        try
        {
            // Nothing is created for a mistyped option or folder.
            await Fails("unknown guidance profile", "quickstart", "--guidance", "nope");
            await Fails("system name must not be empty", "quickstart", "--system", " ");
            await Fails("without a user name or password", "quickstart", "--endpoint", "postgres://app:hunter2@db.example/sales");
            Assert(!Directory.Exists(Path.Combine(tmp, ".boab")), "a rejected quickstart created a workspace");

            File.Copy(Directory.GetFiles(Path.Combine(repoRoot, "tests", "fixtures", "certs"), "*.pem")[0], Path.Combine(tmp, "server.pem"));
            File.WriteAllText(Path.Combine(tmp, "app.py"), "import hashlib\nhashlib.md5()\n");
            var first = await Boab("quickstart", "--system", "Pay", "--criticality", "essential", "--classification", "protected", "--soci", "--guidance", "asd");
            Assert(first.Contains("[1/4] workspace initialised") && first.Contains("[3/4] saved 2 target(s)") && first.Contains("boab check --guidance asd-pqc --fail-on high"), first);
            var ws = BoabWorkspace.Open(tmp);
            Assert(BoabWorkspace.LoadInventory(ws).Any(a => a.AssetType == AssetType.Certificate && a.AlgorithmName != "x509"), "quickstart did not read the certificate");
            Assert(BoabWorkspace.LoadSystems(ws) is [{ IsSoci: true, Classification: Classification.Protected }], "system options were ignored");
            Assert(File.Exists(Path.Combine(ws.ReportsDir, "readiness.html")) && Snapshots.List(ws).Count == 1, "no report or baseline");

            var second = await Boab("quickstart", "--system", "pay");
            Assert(second.Contains("[1/4] workspace found") && second.Contains("[2/4] using system Pay") && second.Contains("[3/4] saved 2 target(s)"), second);
            Assert(Snapshots.List(ws).Count == 1, "the baseline was taken again");
            Assert((await Boab("init")).Trim() == "workspace already initialised", "init on an existing workspace");
        }
        finally
        {
            Directory.Delete(tmp, recursive: true);
        }
    }

    private static async Task TestManageAsync(string repoRoot)
    {
        var tmp = MakeTempDir();
        var original = Console.Out;
        async Task<string> Boab(params string[] args)
        {
            using var output = new StringWriter();
            Console.SetOut(output);
            try { Assert(await global::Boab.Program.RunAsync(["--workspace", tmp, .. args]) == 0, $"{string.Join(' ', args)} failed"); }
            finally { Console.SetOut(original); }
            return output.ToString();
        }
        async Task Fails(string message, params string[] args)
        {
            try { await Boab(args); }
            catch (InvalidOperationException ex)
            {
                Assert(ex.Message.Contains(message, StringComparison.Ordinal), $"expected '{message}', got '{ex.Message}'");
                return;
            }
            Assert(false, $"{string.Join(' ', args)} should fail");
        }
        try
        {
            await Boab("init");
            Assert((await Boab("system", "list")).Trim() == "(no systems)" && (await Boab("plan", "list")).Trim() == "(no plans)", "empty lists");
            await Boab("system", "add", "--name", "Pay");
            var id = JsonNode.Parse(await Boab("system", "list", "--format", "json"))![0]!["id"]!.GetValue<string>();
            await Boab("system", "edit", "--id", id, "--name", "=Pay, \"Co\"", "--soci", "true", "--lifetime-years", "12", "--classification", "protected");
            Assert((await Boab("system", "list", "--format", "csv")).Contains($"{id},\"'=Pay, \"\"Co\"\"\",protected,standard,true,12,"), "system CSV");
            await Fails("expected true or false", "system", "edit", "--id", id, "--soci", "maybe");

            await Boab("scan", "certs", Path.Combine(repoRoot, "tests", "fixtures", "certs"), "--system", id);
            var shown = JsonNode.Parse(await Boab("system", "show", id, "--format", "json"))!;
            Assert(shown["summary"]!["by_migration_status"]!["not_started"]!.GetValue<int>() == 1 && shown["assets"]!.AsArray().Count == 1, "system summary");
            var asset = shown["assets"]![0]!["asset"]!["id"]!.GetValue<string>();
            Assert(JsonNode.Parse(await Boab("inventory", "show", asset))!["score"]!["triage_tier"] is not null, "inventory show has no score");

            await Boab("plan", "generate", "--milestone", "2030");
            var plan = JsonNode.Parse(await Boab("plan", "list", "--format", "json"))![0]!["id"]!.GetValue<string>();
            await Boab("plan", "edit", plan, asset, "--status", "in-progress", "--assignee", "Ops | team", "--target-date", "2028-02-29", "--action", " Swap it ", "--notes", "n");
            var markdown = await Boab("plan", "show", plan, "--format", "md");
            Assert(markdown.Contains("| `in_progress` |") && markdown.Contains("| 2028-02-29 | Ops \\| team | Swap it |") && markdown.Contains("0/1 complete"), markdown);
            await Boab("plan", "edit", plan, asset, "--assignee", "", "--target-date", "", "--status", "complete");
            var item = JsonNode.Parse(await Boab("plan", "show", plan))!["items"]![0]!;
            Assert(item["assignee"] is null && item["target_date"] is null && item["notes"]!.GetValue<string>() == "n", "empty text should clear only what was given");
            await Fails("no changes specified", "plan", "edit", plan, asset);
            await Fails("YYYY-MM-DD", "plan", "edit", plan, asset, "--target-date", "2027-02-29");
            await Fails("--action cannot be empty", "plan", "edit", plan, asset, "--action", " ");
            await Fails("no item or asset", "plan", "edit", plan, plan, "--status", "pending");

            // The Rust edition reads only the underscore form.
            await Boab("vendor", "add", "--vendor", "Zed", "--product", "Box", "--pqc-status", "symmetric-ok");
            Assert((await Boab("vendor", "search", "zed", "--format", "csv")).Contains("Zed,Box,symmetric_ok,"), "vendor status is stored as other editions read it");

            // A name shared by two systems must not pick one of them.
            await Boab("system", "add", "--name", "Twin");
            await Boab("system", "add", "--name", "twin");
            await Fails("multiple systems match 'Twin'", "system", "delete", "Twin");
        }
        finally
        {
            Directory.Delete(tmp, recursive: true);
        }
    }

    private static async Task TestStatusAsync(string repoRoot)
    {
        var tmp = MakeTempDir();
        var original = Console.Out;
        async Task<(int Exit, string Output)> Boab(params string[] args)
        {
            using var output = new StringWriter();
            Console.SetOut(output);
            try { return (await global::Boab.Program.RunAsync(["--workspace", tmp, .. args]), output.ToString()); }
            finally { Console.SetOut(original); }
        }
        try
        {
            await Boab("init");
            Assert((await Boab("status")).Output.Contains("Posture:    UNASSESSED"), "an empty workspace is unassessed, not low");
            Assert((await Boab("status", "--fail-on", "critical")).Exit == 1, "a gate must fail before anything is scanned");

            await Boab("system", "add", "--name", "Pay", "--classification", "protected", "--criticality", "essential");
            await Boab("scan", "certs", Path.Combine(repoRoot, "tests", "fixtures", "certs"), "--system", "Pay");
            var status = JsonNode.Parse((await Boab("status", "--format", "json")).Output)!;
            Assert(status["summary"]!["posture"]!.GetValue<string>() == "high" && status["summary"]!["coverage"]!["assessed"]!.GetValue<int>() == 1, $"unexpected summary: {status["summary"]!.ToJsonString()}");
            Assert(status["certificates"]!["total"]!.GetValue<int>() == 1 && status["certificates"]!["valid_past_2030"]!.GetValue<int>() == 1, "certificate lifecycle counts are wrong");
            Assert(status["next_steps"]!.AsArray().Any(s => s!.GetValue<string>().StartsWith("Plan rotation for 1", StringComparison.Ordinal)), "next steps should mention the certificate");
            Assert((await Boab("status", "--fail-on", "critical")).Exit == 0, "a complete scan below the threshold must pass");

            // A target that cannot be scanned holds the gate until it can.
            await Boab("target", "add", "--name", "gone", "--kind", "codebase", "--value", "./missing");
            await Boab("scan", "run");
            var held = await Boab("status", "--fail-on", "critical");
            Assert(held.Exit == 1 && held.Output.Contains("Posture:    INCOMPLETE"), "a failed target must hold the gate");
            await Boab("target", "remove", "gone");

            // Triage fields that change the score.
            var id = JsonNode.Parse((await Boab("inventory", "list", "--format", "json")).Output)![0]!["asset"]!["id"]!.GetValue<string>();
            await Boab("inventory", "edit", id, "--classification", "top_secret", "--retention-year", "2060", "--difficulty", "high", "--milestone", "2028", "--status", "planned");
            var edited = JsonNode.Parse((await Boab("inventory", "list", "--status", "planned", "--asset-type", "cert", "--sort", "priority", "--format", "json")).Output)!.AsArray();
            Assert(edited.Count == 1 && edited[0]!["score"]!["data_sensitivity"]!.GetValue<int>() == 10 && edited[0]!["score"]!["migration_difficulty"]!.GetValue<int>() == 8, "edits were not saved or filtered");
            Assert(JsonNode.Parse((await Boab("inventory", "list", "--status", "migrated", "--format", "json")).Output)!.AsArray().Count == 0, "--status did not filter");
        }
        finally
        {
            Console.SetOut(original);
            Directory.Delete(tmp, true);
        }
    }

    private static async Task TestCliEndToEndAsync(string repoRoot)
    {
        var tmp = MakeTempDir();
        try
        {
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "init"]) == 0, "init failed");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "system", "add", "--name", "Core API", "--criticality", "essential"]) == 0, "system add failed");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "scan", "codebase", Path.Combine(repoRoot, "tests", "fixtures", "codebase"), "--system", "Core API"]) == 0, "codebase scan failed");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "status"]) == 0, "status failed");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "status", "--format", "md"]) == 0, "status md failed");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "status", "--fail-on", "critical"]) == 1, "status --fail-on critical should fail on broken fixture");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "status", "--system", "Core API", "--format", "json"]) == 0, "status --system json failed");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "status", "--system", "Core API", "--format", "md"]) == 0, "status --system md failed");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "status", "--system", "Core API", "--fail-on", "critical"]) == 1, "status --system --fail-on critical should fail on Core API");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "system", "add", "--name", "Empty Sys", "--criticality", "low"]) == 0, "add Empty Sys failed");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "status", "--system", "Empty Sys", "--fail-on", "moderate"]) == 0, "status --system on clean Empty Sys should pass --fail-on moderate");
            bool missingSysThrew = false;
            try { await Boab.Program.RunAsync(["--workspace", tmp, "status", "--system", "NoSuchSystem"]); }
            catch (InvalidOperationException ex) when (ex.Message.Contains("no system named")) { missingSysThrew = true; }
            Assert(missingSysThrew, "status --system with unknown system should throw");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "system", "show", "Core API", "--format", "json"]) == 0, "system show json failed");
            var checkMd = Path.Combine(tmp, "check-asd.md");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "check", "--guidance", "asd-pqc", "--format", "md", "-o", checkMd]) == 0, "check asd-pqc md failed");
            Assert(File.ReadAllText(checkMd).Contains("ASD ISM"), "check Markdown output missing ASD ISM heading");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "report", "--format", "json"]) == 0, "report json failed");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "report", "--format", "sarif"]) == 0, "report sarif failed");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "vendor", "list", "--format", "csv"]) == 0, "vendor list csv failed");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "vendor", "search", "azure", "--format", "csv"]) == 0, "vendor search csv failed");

            var ws = BoabWorkspace.Open(tmp);
            var firstId = BoabWorkspace.LoadInventory(ws)[0].Id.ToString();
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "inventory", "edit", firstId, "--tag", "internet-facing", "--notes", "Tracked"]) == 0, "inventory edit tag failed");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "inventory", "list", "--tag", "INTERNET-FACING", "--format", "json"]) == 0, "inventory list --tag failed");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "inventory", "edit", firstId, "--remove-tag", "Internet-Facing", "--notes", ""]) == 0, "inventory edit --remove-tag failed");
            var edited = BoabWorkspace.LoadInventory(ws).First(a => a.Id.ToString() == firstId);
            Assert(edited.Tags.Count == 0 && edited.Notes == null, "remove-tag and empty notes must clear fields");

            // Scoring weight overrides in .boab/config.toml
            Assert(!File.ReadAllText(ws.ConfigPath).Contains("[scoring]"), "default config must omit [scoring]");
            bool rejectedWeights = false;
            try { await Boab.Program.RunAsync(["--workspace", tmp, "config", "set", "scoring.weights", "0.5,0.5,0.5,0.0,0.0"]); }
            catch (InvalidOperationException ex) when (ex.Message.Contains("must sum to 1.0")) { rejectedWeights = true; }
            Assert(rejectedWeights, "weights summing above 1.0 must be rejected");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "config", "set", "scoring.weights", "1.0,0.0,0.0,0.0,0.0"]) == 0, "custom scoring weights failed");
            Assert(File.ReadAllText(ws.ConfigPath).Contains("[scoring]"), "custom weights should write [scoring]");
            var customCfg = BoabWorkspace.LoadConfig(ws);
            Assert(customCfg.Scoring.AlgoVulnWeight == 1.0 && customCfg.Scoring.HndlWeight == 0.0, "reloaded custom weights mismatch");
            var rsaAsset = BoabWorkspace.LoadInventory(ws).First(a => a.AlgorithmName.Contains("RSA", StringComparison.OrdinalIgnoreCase));
            var customScore = Scoring.ScoreAsset(rsaAsset, null, DateTimeOffset.UtcNow, customCfg.Scoring);
            Assert(customScore.Priority == customScore.AlgorithmVulnerability, $"expected priority {customScore.AlgorithmVulnerability}, got {customScore.Priority}");
            var customJsonOut = Path.Combine(tmp, "custom.json");
            var customMdOut = Path.Combine(tmp, "custom.md");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "report", "--format", "json", "-o", customJsonOut]) == 0, "custom weight json report failed");
            Assert(File.ReadAllText(customJsonOut).Contains("\"scoring_weights\""), "custom weight json report missing scoring_weights");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "report", "--format", "md", "-o", customMdOut]) == 0, "custom weight md report failed");
            var customMd = File.ReadAllText(customMdOut);
            Assert(customMd.Contains("priority = round(algo_vuln * 1.00 + hndl * 0.00") && customMd.Contains("Custom workspace scoring weights are active"), "the Markdown report must show the weights in use");
            Assert(await Boab.Program.RunAsync(["--workspace", tmp, "config", "set", "scoring.weights", "default"]) == 0, "reset scoring weights failed");

            // Verify X-Wing maps to NIST Level 3 in CBOM and PQC/age private keys are redacted in snippets
            Assert(ReportWriters.NistQuantumSecurityLevel(new CryptoAsset { AlgorithmName = "X-Wing", PqcStatus = PqcStatus.Hybrid }) == 3, "X-Wing should map to NIST Level 3");
            var secretDir = Directory.CreateDirectory(Path.Combine(tmp, "secret-check")).FullName;
            File.WriteAllText(
                Path.Combine(secretDir, "keys.conf"),
                "X25519 AGE-SECRET-KEY-1QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L\n"
                + "ML-DSA-65 -----BEGIN ML-DSA PRIVATE KEY----- PQCSECRETBODY -----END ML-DSA PRIVATE KEY-----\n");
            var secretScan = CodebaseScanner.ScanDirectory(secretDir);
            var secretJson = JsonSerializer.Serialize(secretScan, BoabJson.Options);
            Assert(!secretJson.Contains("QPZRY9X8GF2TVDW0S3"), "age secret key leaked into scan snippet");
            Assert(!secretJson.Contains("PQCSECRETBODY"), "hyphenated PQC private key leaked into scan snippet");
            Assert(secretJson.Contains("[REDACTED PRIVATE KEY]"), "redaction marker missing for redacted private key");
            Assert(!File.ReadAllText(ws.ConfigPath).Contains("[scoring]"), "reset to default must omit [scoring]");

            // Verify --probe-hsts is blocked in air-gapped mode
            bool blocked = false;
            try
            {
                await TlsScanner.ScanTargetsAsync(["example.com:443"], new TlsScanOptions { ProbeHsts = true, AirGapped = true });
            }
            catch (InvalidOperationException ex) when (ex.Message.Contains("air-gapped"))
            {
                blocked = true;
            }
            Assert(blocked, "--probe-hsts must be rejected in air-gapped mode");
        }
        finally { Directory.Delete(tmp, true); }
    }
}
