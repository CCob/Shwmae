using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Web.Script.Serialization;

namespace Shwmae.VBS {
    [Flags]
    internal enum NgcIsoAbiFlags {
        None = 0,
        TestEncryptOracle = 1,
        TestDecryptOracle = 2
    }

    internal sealed class NgcIsoAbi {
        private const string AbiFileName = "NgcIsoAbi.json";
        private const string UpdateScriptName = "Update-NgcIsoAbi.ps1";
        private readonly IReadOnlyDictionary<string, int> operations;
        private readonly IReadOnlyList<NgcSvcCacheTableEntry> ngcSvcCacheTables;

        private NgcIsoAbi(
            string version,
            IReadOnlyDictionary<string, int> operations,
            NgcIsoAbiFlags flags,
            IReadOnlyList<NgcSvcCacheTableEntry> ngcSvcCacheTables) {

            Version = version;
            this.operations = operations;
            Flags = flags;
            this.ngcSvcCacheTables = ngcSvcCacheTables ?? Array.Empty<NgcSvcCacheTableEntry>();
        }

        public string Version { get; }

        public NgcIsoAbiFlags Flags { get; }

        public bool HasFlag(NgcIsoAbiFlags flag) {
            return (Flags & flag) == flag;
        }

        public ulong GetNgcSvcCacheTableRva(string architecture, string version) {
            var matches = ngcSvcCacheTables.Where(entry =>
                string.Equals(entry.Architecture, architecture, StringComparison.OrdinalIgnoreCase) &&
                entry.Versions != null && entry.Versions.Contains(version)).ToList();
            if (matches.Count == 0) {
                throw new NotSupportedException(
                    $"ngcsvc.dll {version} ({architecture}) has no cache-table RVA in {AbiFileName}. " +
                    "Run 'Shwmae.exe enum --fetch-pdb' to resolve it directly for this run, or " +
                    GetUpdateInstructions(Path.Combine(AppContext.BaseDirectory, AbiFileName), false));
            }
            if (matches.Count != 1)
                throw new InvalidDataException(
                    $"ngcsvc.dll {version} ({architecture}) is assigned to more than one cache-table RVA.");
            if (matches[0].PinCacheManagerRva <= 0)
                throw new InvalidDataException(
                    $"ngcsvc.dll {version} ({architecture}) has an invalid cache-table RVA.");
            return checked((ulong)matches[0].PinCacheManagerRva);
        }

        public int GetOperationNumber(string operation) {
            if (!operations.TryGetValue(operation, out int operationNumber)) {
                throw new NotSupportedException(
                    $"NgcIso {Version} does not expose RPC operation '{operation}'.");
            }

            return operationNumber;
        }

        public static NgcIsoAbi LoadSystem() {
            string imagePath = Path.Combine(Environment.SystemDirectory, "NgcIso.exe");
            string abiPath = Path.Combine(AppContext.BaseDirectory, AbiFileName);
            return Load(abiPath, imagePath);
        }

        internal static NgcIsoAbi Load(string abiPath, string imagePath) {
            if (!File.Exists(imagePath)) {
                throw new FileNotFoundException("NgcIso.exe was not found.", imagePath);
            }

            string version = NormalizeVersion(FileVersionInfo.GetVersionInfo(imagePath).FileVersion);
            var serializer = new JavaScriptSerializer();
            string abiJson = ReadAbiJson(abiPath);
            var document = serializer.Deserialize<NgcIsoAbiDocument>(abiJson);
            var matches = document?.Abis?
                .Where(abi => abi.Versions != null && abi.Versions.Contains(version))
                .ToList();

            if (matches == null || matches.Count == 0) {
                return LoadBracketedVersion(document, version, abiPath);
            }
            if (matches.Count != 1) {
                throw new InvalidDataException(
                    $"NgcIso {version} is assigned to more than one ABI in {Path.GetFileName(abiPath)}.");
            }
            if (matches[0].Operations == null || matches[0].Operations.Count == 0) {
                throw new InvalidDataException($"NgcIso {version} has no operations in the ABI file.");
            }

            return new NgcIsoAbi(
                version,
                matches[0].Operations,
                ParseFlags(matches[0].Flags, abiPath),
                document.NgcSvcCacheTables);
        }

        private static string ReadAbiJson(string abiPath) {
            if (File.Exists(abiPath)) {
                return File.ReadAllText(abiPath);
            }

            using (Stream stream = typeof(NgcIsoAbi).Assembly.GetManifestResourceStream(
                "Shwmae.NgcIsoAbi.json")) {
                if (stream == null) {
                    throw new FileNotFoundException(
                        $"The NgcIso ABI file and embedded resource were not found. " +
                        GetUpdateInstructions(abiPath),
                        abiPath);
                }

                using (var reader = new StreamReader(stream)) {
                    return reader.ReadToEnd();
                }
            }
        }

        private static NgcIsoAbi LoadBracketedVersion(
            NgcIsoAbiDocument document,
            string version,
            string abiPath) {

            var requestedVersion = new Version(version);
            var knownVersions = document?.Abis?
                .Where(abi => abi.Versions != null && abi.Operations != null)
                .SelectMany(abi => abi.Versions.Select(knownVersion => new {
                    Text = knownVersion,
                    Version = ParseAbiVersion(knownVersion, abiPath),
                    Abi = abi
                }))
                .OrderBy(known => known.Version)
                .ToList();

            var previous = knownVersions?.LastOrDefault(known => known.Version < requestedVersion);
            var next = knownVersions?.FirstOrDefault(known => known.Version > requestedVersion);

            if (previous == null || next == null ||
                !AbiEntriesEqual(previous.Abi, next.Abi, abiPath)) {
                throw new NotSupportedException(
                    $"NgcIso {version} is not present in {Path.GetFileName(abiPath)}, and its " +
                    $"adjacent known versions do not establish a compatible ABI. {GetUpdateInstructions(abiPath)}");
            }

            Console.Error.WriteLine(
                $"WARNING: NgcIso {version} is not listed in {Path.GetFileName(abiPath)}; " +
                $"using the matching ABI shared by {previous.Text} and {next.Text}. " +
                GetUpdateInstructions(abiPath));

            return new NgcIsoAbi(
                version,
                previous.Abi.Operations,
                ParseFlags(previous.Abi.Flags, abiPath),
                document.NgcSvcCacheTables);
        }

        private static bool AbiEntriesEqual(
            NgcIsoAbiEntry first,
            NgcIsoAbiEntry second,
            string abiPath) {

            return OperationMapsEqual(first.Operations, second.Operations) &&
                ParseFlags(first.Flags, abiPath) == ParseFlags(second.Flags, abiPath);
        }

        private static NgcIsoAbiFlags ParseFlags(IEnumerable<string> flagNames, string abiPath) {
            var flags = NgcIsoAbiFlags.None;
            foreach (string flagName in flagNames ?? Enumerable.Empty<string>()) {
                if (!Enum.TryParse(flagName, false, out NgcIsoAbiFlags flag) ||
                    flag == NgcIsoAbiFlags.None ||
                    !Enum.IsDefined(typeof(NgcIsoAbiFlags), flag)) {
                    throw new InvalidDataException(
                        $"'{flagName}' is not a valid NgcIso ABI flag in {Path.GetFileName(abiPath)}.");
                }
                flags |= flag;
            }
            return flags;
        }

        private static System.Version ParseAbiVersion(string version, string abiPath) {
            if (!System.Version.TryParse(version, out System.Version parsedVersion)) {
                throw new InvalidDataException(
                    $"'{version}' is not a valid version in {Path.GetFileName(abiPath)}.");
            }
            return parsedVersion;
        }

        private static bool OperationMapsEqual(
            IReadOnlyDictionary<string, int> first,
            IReadOnlyDictionary<string, int> second) {

            return first.Count == second.Count &&
                first.All(operation =>
                    second.TryGetValue(operation.Key, out int opnum) &&
                    operation.Value == opnum);
        }

        private static string GetUpdateInstructions(string abiPath,
            bool capitalize = true) {
            string scriptPath = Path.Combine(
                Path.GetDirectoryName(Path.GetFullPath(abiPath)),
                UpdateScriptName);
            return $"{(capitalize ? "Run" : "run")} '{scriptPath}' in PowerShell on this host to update {AbiFileName}.";
        }

        private static string NormalizeVersion(string fileVersion) {
            if (String.IsNullOrWhiteSpace(fileVersion)) {
                throw new InvalidDataException("NgcIso.exe has no file version.");
            }

            string version = fileVersion.Split((char[])null, StringSplitOptions.RemoveEmptyEntries)[0];
            if (!System.Version.TryParse(version, out _)) {
                throw new InvalidDataException($"NgcIso.exe has an invalid file version: '{fileVersion}'.");
            }
            return version;
        }
    }

    internal sealed class NgcIsoAbiDocument {
        public List<NgcIsoAbiEntry> Abis { get; set; }
        public List<NgcSvcCacheTableEntry> NgcSvcCacheTables { get; set; }
    }

    internal sealed class NgcIsoAbiEntry {
        public List<string> Versions { get; set; }
        public List<string> Flags { get; set; }
        public Dictionary<string, int> Operations { get; set; }
    }

    internal sealed class NgcSvcCacheTableEntry {
        public string Architecture { get; set; }
        public List<string> Versions { get; set; }
        public long PinCacheManagerRva { get; set; }
    }
}
