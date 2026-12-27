using System.Reflection;
using System.Text.Json;
using Boab.Models;

namespace Boab.Core;

public static class VendorRegistry
{
    public static VendorRegistryFile LoadBundled()
    {
        using var stream = Assembly.GetExecutingAssembly()
            .GetManifestResourceStream("Boab.Data.vendor-pqc-registry.json")
            ?? throw new InvalidOperationException("Embedded vendor-pqc-registry.json not found");
        return JsonSerializer.Deserialize<VendorRegistryFile>(stream, BoabJson.Options) ?? new VendorRegistryFile();
    }

    public static VendorRegistryFile LoadMerged(BoabWorkspace ws)
    {
        var merged = LoadBundled();
        if (!File.Exists(ws.VendorOverridesPath)) return merged;
        var overrides = JsonSerializer.Deserialize<VendorRegistryFile>(
            File.ReadAllText(ws.VendorOverridesPath), BoabJson.Options);
        if (overrides == null) return merged;

        foreach (var ov in overrides.Entries)
        {
            var idx = merged.Entries.FindIndex(e =>
                string.Equals(e.Vendor, ov.Vendor, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(e.Product, ov.Product, StringComparison.OrdinalIgnoreCase));
            if (idx >= 0) merged.Entries[idx] = ov;
            else merged.Entries.Add(ov);
        }
        return merged;
    }

    /// <summary>Entries by vendor, then product, whatever their case.</summary>
    public static IEnumerable<VendorEntry> Sorted(VendorRegistryFile registry) =>
        registry.Entries.OrderBy(e => e.Vendor.ToLowerInvariant(), StringComparer.Ordinal).ThenBy(e => e.Product.ToLowerInvariant(), StringComparer.Ordinal);

    public static void SaveOverride(BoabWorkspace ws, VendorEntry entry)
    {
        var file = File.Exists(ws.VendorOverridesPath)
            ? JsonSerializer.Deserialize<VendorRegistryFile>(File.ReadAllText(ws.VendorOverridesPath), BoabJson.Options) ?? new()
            : new VendorRegistryFile();
        entry.LastVerifiedAt = DateTimeOffset.UtcNow;
        var idx = file.Entries.FindIndex(e =>
            string.Equals(e.Vendor, entry.Vendor, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(e.Product, entry.Product, StringComparison.OrdinalIgnoreCase));
        if (idx >= 0) file.Entries[idx] = entry;
        else file.Entries.Add(entry);
        BoabWorkspace.WriteTextAtomic(ws.VendorOverridesPath, CanonicalJson.Of(new { entries = file.Entries }));
    }

    public static byte[] LoadBannerLogoBytes()
    {
        using var stream = Assembly.GetExecutingAssembly()
            .GetManifestResourceStream("Boab.Assets.boab-logo-banner.png")
            ?? throw new InvalidOperationException("Embedded boab-logo-banner.png not found");
        using var ms = new MemoryStream();
        stream.CopyTo(ms);
        return ms.ToArray();
    }
}
