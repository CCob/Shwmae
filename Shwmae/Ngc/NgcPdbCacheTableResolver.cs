using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Http;
using SharpPdb.Windows;

namespace Shwmae.Ngc {
    internal sealed class NgcPdbIdentity {
        internal NgcPdbIdentity(Guid id, uint age, string pdbName) {
            Id = id;
            Age = age;
            PdbName = pdbName;
        }

        internal Guid Id { get; }
        internal uint Age { get; }
        internal string PdbName { get; }
        internal string IdentifierPath => Id.ToString("N").ToUpperInvariant() +
            Age.ToString("X", CultureInfo.InvariantCulture);
    }

    internal static class NgcPdbCacheTableResolver {
        const long MaximumPdbSize = 512L * 1024 * 1024;
        const string SymbolServer = "https://msdl.microsoft.com/download/symbols";

        internal static ulong Resolve(NgcPdbIdentity identity,
            string architecture, string version) {
            if (!string.Equals(identity.PdbName, "ngcsvc.pdb",
                StringComparison.OrdinalIgnoreCase)) {
                throw new InvalidDataException(
                    $"ngcsvc.dll references unexpected PDB '{identity.PdbName}'");
            }

            var pdbPath = GetPdb(identity);

            using (var pdb = new PdbFile(pdbPath)) {
                EnsurePdbIdentity(pdb, identity);
                var matches = pdb.PublicsStream.PublicSymbols.Where(symbol => {
                    var name = symbol.Name.String;
                    return name != null &&
                        name.StartsWith("?pinCacheManager@", StringComparison.Ordinal) &&
                        name.Contains("??Instance@PinCacheManager@");
                }).ToArray();
                if (matches.Length != 1) {
                    throw new InvalidDataException(
                        $"Expected one PinCacheManager global in {identity.PdbName}, found {matches.Length}");
                }

                var symbol = matches[0];
                if (symbol.Segment == 0 ||
                    symbol.Segment > pdb.DbiStream.SectionHeaders.Length) {
                    throw new InvalidDataException(
                        "PinCacheManager has an invalid PDB section index");
                }
                var section = pdb.DbiStream.SectionHeaders[symbol.Segment - 1];
                var rva = checked((ulong)section.VirtualAddress + symbol.Offset);
                if (rva == 0)
                    throw new InvalidDataException("PinCacheManager resolved to RVA zero");

                Console.WriteLine(
                    $"[+] Resolved {architecture} ngcsvc.dll {version} PinCacheManager RVA 0x{rva:X}");
                return rva;
            }
        }

        internal static IReadOnlyDictionary<string, ulong> ResolvePublicSymbols(
            NgcPdbIdentity identity, IEnumerable<string> symbolNames) {
            var requested = new HashSet<string>(symbolNames ?? Enumerable.Empty<string>(),
                StringComparer.Ordinal);
            if (requested.Count == 0)
                throw new ArgumentException("At least one PDB symbol is required",
                    nameof(symbolNames));

            var pdbPath = GetPdb(identity);
            using (var pdb = new PdbFile(pdbPath)) {
                EnsurePdbIdentity(pdb, identity);
                var result = new Dictionary<string, ulong>(StringComparer.Ordinal);
                foreach (var symbol in pdb.PublicsStream.PublicSymbols) {
                    var name = symbol.Name.String;
                    if (name == null || !requested.Contains(name))
                        continue;
                    if (result.ContainsKey(name))
                        throw new InvalidDataException(
                            $"PDB '{identity.PdbName}' contains duplicate public symbol '{name}'");
                    if (symbol.Segment == 0 ||
                        symbol.Segment > pdb.DbiStream.SectionHeaders.Length) {
                        throw new InvalidDataException(
                            $"PDB symbol '{name}' has an invalid section index");
                    }
                    var section = pdb.DbiStream.SectionHeaders[symbol.Segment - 1];
                    var rva = checked((ulong)section.VirtualAddress + symbol.Offset);
                    if (rva == 0)
                        throw new InvalidDataException($"PDB symbol '{name}' resolved to RVA zero");
                    result.Add(name, rva);
                }

                var missing = requested.Where(name => !result.ContainsKey(name)).ToArray();
                if (missing.Length != 0)
                    throw new InvalidDataException(
                        $"PDB '{identity.PdbName}' does not publish: {string.Join(", ", missing)}");
                return result;
            }
        }

        static string GetPdb(NgcPdbIdentity identity) {
            var cacheRoot = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Shwmae", "PdbCache", identity.PdbName, identity.IdentifierPath);
            var pdbPath = Path.Combine(cacheRoot, identity.PdbName);
            Directory.CreateDirectory(cacheRoot);

            if (!IsMatchingPdb(pdbPath, identity)) {
                DownloadPdb(identity, pdbPath);
            } else {
                Console.WriteLine($"[=] Using cached PDB {pdbPath}");
            }
            return pdbPath;
        }

        static bool IsMatchingPdb(string path, NgcPdbIdentity identity) {
            if (!File.Exists(path))
                return false;
            try {
                using (var pdb = new PdbFile(path)) {
                    EnsurePdbIdentity(pdb, identity);
                    return true;
                }
            } catch {
                return false;
            }
        }

        static void EnsurePdbIdentity(PdbFile pdb, NgcPdbIdentity identity) {
            var header = pdb.InfoStream.Header;
            // Public/stripped Microsoft PDBs can carry a newer internal age
            // than the PE's CodeView record. The symbol-server path already
            // selects by CodeView GUID+age, while the GUID remains stable.
            if (header.Guid != identity.Id) {
                throw new InvalidDataException(
                    $"The downloaded PDB does not match '{identity.PdbName}'");
            }
        }

        static void DownloadPdb(NgcPdbIdentity identity, string destination) {
            var url = string.Join("/", SymbolServer,
                Uri.EscapeDataString(identity.PdbName),
                identity.IdentifierPath,
                Uri.EscapeDataString(identity.PdbName));
            var temporaryPath = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";
            Console.WriteLine($"[=] Downloading matching {identity.PdbName} from {url}");
            try {
                using (var client = new HttpClient())
                using (var response = client.GetAsync(url,
                    HttpCompletionOption.ResponseHeadersRead).GetAwaiter().GetResult()) {
                    response.EnsureSuccessStatusCode();
                    var contentLength = response.Content.Headers.ContentLength;
                    if (contentLength.HasValue && contentLength.Value > MaximumPdbSize)
                        throw new InvalidDataException("The PDB is larger than the safety limit");
                    using (var input = response.Content.ReadAsStreamAsync().GetAwaiter().GetResult())
                    using (var output = new FileStream(temporaryPath, FileMode.CreateNew,
                        FileAccess.Write, FileShare.None, 81920, FileOptions.SequentialScan)) {
                        input.CopyTo(output);
                        if (output.Length == 0 || output.Length > MaximumPdbSize)
                            throw new InvalidDataException("The downloaded PDB has an invalid size");
                    }
                }

                using (var pdb = new PdbFile(temporaryPath))
                    EnsurePdbIdentity(pdb, identity);
                if (File.Exists(destination))
                    File.Delete(destination);
                File.Move(temporaryPath, destination);
            } finally {
                if (File.Exists(temporaryPath))
                    File.Delete(temporaryPath);
            }
        }
    }
}
