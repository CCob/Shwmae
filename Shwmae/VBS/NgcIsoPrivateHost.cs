using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading;
using NtCoreLib;
using NtCoreLib.Ndr.Marshal;
using NtCoreLib.Process.Kernel;
using NtCoreLib.Win32.Service;

namespace Shwmae.VBS {
    /// <summary>
    /// Owns a fresh NgcIso trustlet while the normal VTL0 NGC services are
    /// stopped. This gives one client exclusive ownership of the TPM callback
    /// session and avoids inheriting callback state from NgcCtnrSvc.
    /// </summary>
    internal sealed class NgcIsoPrivateHost : IDisposable {
        sealed class ServiceState {
            internal string Name;
            internal Service Service;
            internal bool WasRunning;
        }

        sealed class ContainerImport {
            internal Guid Id;
            internal int TrustLevel;
            internal string Sid;
            internal List<SecretStoreImport> Stores = new List<SecretStoreImport>();
        }

        sealed class SecretStoreImport {
            internal int ProtectorId;
            internal byte[] Envelope;
        }

        const string StartedEventName =
            "Global\\NgcIsoTrustletStartedEvent_29D0924B-0E8D-456F-A46A-5391ACF15AD6";
        static readonly TimeSpan TransitionTimeout = TimeSpan.FromSeconds(20);

        readonly ServiceState[] services;
        readonly bool verbose;
        NtProcess process;
        bool disposed;

        internal NgcIsoClientTpmSupport Client { get; private set; }

        internal NgcIsoPrivateHost(bool verbose, NgcIsoAbi abi) {
            this.verbose = verbose;
            using (var impersonation = Utils.Impersonate("SYSTEM")) {
                if (impersonation == null)
                    throw new InvalidOperationException("Failed to impersonate SYSTEM for NGC service control");
                using (var scm = ServiceControlManager.Open(ServiceControlManagerAccessRights.Connect)) {
                    // Stop the higher-level Passport service first. Restore in the
                    // reverse order so the container service is available first.
                    services = new[] {
                        OpenService(scm, "NgcSvc"),
                        OpenService(scm, "NgcCtnrSvc"),
                    };
                }
            }

            try {
                StopServices();
                WaitForSystemNgcIsoExit();
                StartPrivateNgcIso(abi);
            } catch {
                DisposePrivateState();
                RestoreServices();
                DisposeServices();
                throw;
            }
        }

        static ServiceState OpenService(ServiceControlManager scm, string name) {
            Service service;
            try {
                // MAXIMUM_ALLOWED avoids failing the open solely because one
                // service's DACL omits an unrelated requested right. The
                // subsequent control call still fails explicitly if STOP was
                // not granted.
                service = scm.OpenService(name, ServiceAccessRights.MaximumAllowed);
            } catch (Exception exception) {
                throw new UnauthorizedAccessException(
                    $"Failed to open service {name} for NGC isolation: {exception.Message}", exception);
            }
            var status = service.QueryStatus(true).Result.CurrentState;
            return new ServiceState {
                Name = name,
                Service = service,
                WasRunning = status == ServiceStatus.Running ||
                    status == ServiceStatus.StartPending ||
                    status == ServiceStatus.StopPending,
            };
        }

        void StopServices() {
            foreach (var service in services.Where(item => item.WasRunning)) {
                var state = service.Service.QueryStatus(true).Result.CurrentState;
                if (state != ServiceStatus.Stopped && state != ServiceStatus.StopPending)
                    service.Service.Control(ServiceControlCode.Stop);
                WaitForServiceState(service, ServiceStatus.Stopped);
                if (verbose)
                    Console.WriteLine($"[=] Stopped {service.Name} gracefully");
            }
        }

        static void WaitForServiceState(ServiceState service, ServiceStatus expected) {
            var timer = Stopwatch.StartNew();
            while (service.Service.QueryStatus(true).Result.CurrentState != expected) {
                if (timer.Elapsed >= TransitionTimeout)
                    throw new TimeoutException($"Timed out waiting for {service.Name} to enter {expected}");
                Thread.Sleep(100);
            }
        }

        static void WaitForSystemNgcIsoExit() {
            var timer = Stopwatch.StartNew();
            while (true) {
                var processes = Process.GetProcessesByName("NgcIso");
                try {
                    if (processes.Length == 0)
                        return;
                } finally {
                    foreach (var candidate in processes)
                        candidate.Dispose();
                }
                if (timer.Elapsed >= TransitionTimeout)
                    throw new TimeoutException("Timed out waiting for the system NgcIso instance to exit");
                Thread.Sleep(100);
            }
        }

        void StartPrivateNgcIso(NgcIsoAbi abi) {
            var worldSid = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
            var account = (NTAccount)worldSid.Translate(typeof(NTAccount));
            var eventSecurity = new EventWaitHandleSecurity();
            eventSecurity.AddAccessRule(new EventWaitHandleAccessRule(account,
                EventWaitHandleRights.FullControl, AccessControlType.Allow));

            using (var started = new EventWaitHandle(false, EventResetMode.ManualReset,
                StartedEventName, out _, eventSecurity)) {
                started.Reset();
                using (var impersonation = Utils.Impersonate("LocalService")) {
                    var imagePath = Path.Combine(Environment.SystemDirectory, "NgcIso.exe");
                    process = NtProcess.Create(new NtProcessCreateConfig {
                        Secure = true,
                        ImagePath = NtFileUtils.DosFileNameToNt(imagePath),
                    }).Process;
                }

                if (!started.WaitOne(TransitionTimeout))
                    throw new TimeoutException("Timed out waiting for the private NgcIso instance to start");
            }

            using (var impersonation = Utils.Impersonate("LocalService")) {
                Client = new NgcIsoClientTpmSupport(verbose, abi);
                Client.Connect("\\RPC Control\\NgcTrustletChannel");
                Check(Client.s_NgcIsoInitializeTpm(Client.TbsHandle()),
                    nameof(Client.s_NgcIsoInitializeTpm));
            }

            if (verbose)
                Console.WriteLine($"[=] Started private NgcIso process {process.ProcessId} and initialized TPM callbacks");
        }

        internal void ImportContainers(string rootPath, BaseOptions options) {
            var imports = ReadContainers(rootPath, options);
            using (var impersonation = Utils.Impersonate("LocalService")) {
                foreach (var import in imports) {
                    Check(Client.AddExistingContainer(import.Id, import.TrustLevel, out var context),
                        "s_NgcIsoAddExistingContainer");
                    try {
                        foreach (var store in import.Stores)
                            ImportSecretStore(context, store.ProtectorId, store.Envelope);
                    } finally {
                        try {
                            Client.s_NgcIsoCloseContainer(ref context);
                        } catch {
                        }
                    }
                    if (verbose)
                        Console.WriteLine($"[=] Imported container {import.Id} with {import.Stores.Count} protector store(s)");
                }
            }
        }

        static ContainerImport[] ReadContainers(string rootPath, BaseOptions options) {
            var root = rootPath ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                @"ServiceProfiles\LocalService\AppData\Local\Microsoft\Ngc");
            RecoveryBlobBundle recoveryBundle = null;
            if (!string.IsNullOrWhiteSpace(options.RecoveryBlob))
                recoveryBundle = RecoveryBlobBundle.Decode(options.RecoveryBlob);

            using (var impersonation = Utils.Impersonate("SYSTEM")) {
                return Directory.GetDirectories(root)
                    .Where(path => Guid.TryParse(Path.GetFileName(path), out _) &&
                        File.Exists(Path.Combine(path, "Container.json")) &&
                        !File.Exists(Path.Combine(path, "1.dat")))
                    .Select(path => ReadContainer(path, options, recoveryBundle))
                    .ToArray();
            }
        }

        static ContainerImport ReadContainer(string path, BaseOptions options,
            RecoveryBlobBundle recoveryBundle) {
            var containerJson = JsonDocument.Parse(File.ReadAllText(Path.Combine(path, "Container.json"))).RootElement;
            var import = new ContainerImport {
                Id = containerJson.GetProperty("id").GetGuid(),
                Sid = containerJson.GetProperty("sid").GetString(),
                TrustLevel = containerJson.GetProperty("trustLevel").GetInt32(),
            };

            var protectorsPath = Path.Combine(path, "Protectors.json");
            if (!File.Exists(protectorsPath))
                return import;

            var protectors = JsonDocument.Parse(File.ReadAllText(protectorsPath)).RootElement;
            AddStore(import, protectors, "pin", "secretStore", 1);
            AddStore(import, protectors, "bio", "secretStore", 2);
            AddStore(import, protectors, "bio", "secureBioSecretStore", 7);
            AddStore(import, protectors, "pba", "secretStore", 5);
            if (protectors.TryGetProperty("companion", out var companion)) {
                AddStore(import, companion, "secretStore", 6);
            } else if (protectors.TryGetProperty("companionDevice", out companion)) {
                AddStore(import, companion, "secretStore", 6);
            }

            if (protectors.TryGetProperty("recovery", out var recovery)) {
                var target = recoveryBundle != null && recoveryBundle.HasSecretStore &&
                    string.Equals(import.Sid, options.SID, StringComparison.OrdinalIgnoreCase);
                if (target) {
                    import.Stores.Add(new SecretStoreImport {
                        ProtectorId = 3,
                        Envelope = recoveryBundle.SecretStoreEnvelope,
                    });
                } else {
                    AddStore(import, recovery, "secretStore", 3);
                }
            }

            return import;
        }

        static void AddStore(ContainerImport import, JsonElement root, string protectorName,
            string storeName, int protectorId) {
            if (!root.TryGetProperty(protectorName, out var protector))
                return;
            AddStore(import, protector, storeName, protectorId);
        }

        static void AddStore(ContainerImport import, JsonElement protector,
            string storeName, int protectorId) {
            if (!protector.TryGetProperty(storeName, out var store) ||
                !store.TryGetProperty("encryptedCbor", out var encryptedCbor) ||
                encryptedCbor.ValueKind != JsonValueKind.String ||
                string.IsNullOrWhiteSpace(encryptedCbor.GetString())) {
                return;
            }

            var version = store.TryGetProperty("version", out var versionElement) &&
                versionElement.ValueKind == JsonValueKind.Number ? versionElement.GetInt32() : 1;
            var type = store.TryGetProperty("type", out var typeElement) &&
                typeElement.ValueKind == JsonValueKind.Number ? typeElement.GetInt32() : 1;
            import.Stores.Add(new SecretStoreImport {
                ProtectorId = protectorId,
                Envelope = BuildEncryptedStructEnvelope(
                    Convert.FromBase64String(encryptedCbor.GetString()), version, type),
            });
        }

        void ImportSecretStore(NdrContextHandle container, int protectorId, byte[] envelope) {
            Check(Client.s_NgcIsoCreateBuffer(envelope.Length, out var buffer),
                nameof(Client.s_NgcIsoCreateBuffer));
            try {
                Check(Client.s_NgcIsoImportData(buffer, envelope.Length, envelope, out _),
                    nameof(Client.s_NgcIsoImportData));
                Check(Client.s_NgcIsoContainerImportBuffer(container, buffer, new NdrEnum16(2),
                    sizeof(int), BitConverter.GetBytes(protectorId), out _),
                    nameof(Client.s_NgcIsoContainerImportBuffer));
            } finally {
                try {
                    Client.s_NgcIsoCloseBuffer(ref buffer);
                } catch {
                }
            }
        }

        static byte[] BuildEncryptedStructEnvelope(byte[] encryptedCbor, int version, int type) {
            using (var stream = new MemoryStream())
            using (var writer = new BinaryWriter(stream)) {
                writer.Write((byte)0xA3);
                WriteText(writer, "version");
                WriteUnsigned(writer, version);
                WriteText(writer, "type");
                WriteUnsigned(writer, type);
                WriteText(writer, "encryptedCbor");
                WriteText(writer, Convert.ToBase64String(encryptedCbor));
                return stream.ToArray();
            }
        }

        static void WriteUnsigned(BinaryWriter writer, int value) {
            if (value >= 0 && value < 24) {
                writer.Write((byte)value);
            } else if (value >= 0 && value < 0x100) {
                writer.Write((byte)0x18);
                writer.Write((byte)value);
            } else {
                throw new InvalidDataException($"Unsupported EncryptedStruct value {value}");
            }
        }

        static void WriteText(BinaryWriter writer, string value) {
            var bytes = Encoding.UTF8.GetBytes(value);
            if (bytes.Length < 24) {
                writer.Write((byte)(0x60 | bytes.Length));
            } else if (bytes.Length < 0x100) {
                writer.Write((byte)0x78);
                writer.Write((byte)bytes.Length);
            } else if (bytes.Length < 0x10000) {
                writer.Write((byte)0x79);
                writer.Write((byte)(bytes.Length >> 8));
                writer.Write((byte)bytes.Length);
            } else {
                writer.Write((byte)0x7A);
                writer.Write((byte)(bytes.Length >> 24));
                writer.Write((byte)(bytes.Length >> 16));
                writer.Write((byte)(bytes.Length >> 8));
                writer.Write((byte)bytes.Length);
            }
            writer.Write(bytes);
        }

        void DisposePrivateState() {
            try {
                Client?.Dispose();
            } catch {
            }
            Client = null;
            if (process != null) {
                try {
                    process.Terminate(0);
                    WaitForSystemNgcIsoExit();
                } catch {
                }
                process.Dispose();
                process = null;
            }
        }

        void RestoreServices() {
            foreach (var service in services.Reverse().Where(item => item.WasRunning)) {
                try {
                    if (service.Service.QueryStatus(true).Result.CurrentState == ServiceStatus.Stopped) {
                        service.Service.Start(null);
                        WaitForServiceState(service, ServiceStatus.Running);
                        if (verbose)
                            Console.WriteLine($"[=] Restarted {service.Name}");
                    }
                } catch (Exception exception) {
                    Console.Error.WriteLine($"[!] Failed to restart {service.Name}: {exception.Message}");
                }
            }
        }

        void DisposeServices() {
            foreach (var service in services)
                service.Service.Dispose();
        }

        static void Check(int result, string operation) {
            if (result < 0)
                throw new InvalidOperationException($"{operation} failed with 0x{result:x8}.");
        }

        public void Dispose() {
            if (disposed)
                return;
            disposed = true;
            DisposePrivateState();
            RestoreServices();
            DisposeServices();
        }
    }
}
