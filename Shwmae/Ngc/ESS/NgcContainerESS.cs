using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using Dahomey.Cbor;
using Dahomey.Cbor.Attributes;
using Dahomey.Cbor.Serialization.Conventions;
using DPAPI;
using NtCoreLib;
using NtCoreLib.Security.Authorization;
using Shwmae.Ngc.ESS.Keys;
using Shwmae.Ngc.ESS.Authentication;
using Shwmae.Ngc.ESS.Protectors;
using Shwmae.Ngc.Interface;
using Shwmae.Ngc.Interface.Protectors;
using Shwmae.Vault;
using Shwmae.VBS;

namespace Shwmae.Ngc.ESS {

    [CborNamingConvention(typeof(CamelCaseNamingConvention))]
    public class ProtectedProperties {
        public ushort[] SecureId { get; private set; }

        public AuthPub AuthPub { get; private set; }
    }

    public class AuthPub {
        public string SoftwareCacheNoneSecret { get; private set; }
        public string SoftwareCacheUnderLockSecret { get; private set; }
        public string SoftwareCacheWhenUnlockedSecret { get; private set; }
    }

    internal class NgcContainerESS : NgcContainerGeneric {

        public override NgcContainerFormat Format => NgcContainerFormat.Modern;

        public override NgcContainerTrustLevel TrustLevel { get; }

        public override NgcContainerFlags Flags {
            get {
                var flags = NgcContainerFlags.None;
                var bio = Protectors?.OfType<BioProtectorESS>().FirstOrDefault(protector => protector.IsValid);
                if (bio == null)
                    return flags;

                // Store format v2 binds the ciphertext to its originating
                // container/protector. The pre-v2 foreign-import primitive is
                // shared by the PrintSwap and PrintForge chains.
                if (bio.HasBioProtectedPassword && bio.HasSecretStore && bio.SecretStoreVersion < 2)
                    flags |= NgcContainerFlags.BioProtectedPassword;
                if (bio.HasSecureBioSecretStore && bio.SecureBioSecretStoreVersion < 2)
                    flags |= NgcContainerFlags.SecureBioForeignImport;
                return flags;
            }
        }

        public IIumDecrypt Decryption { get; private set; }
       
        public string SecureId { get; private set;}

        public ProtectedProperties ProtectedProperties { get; private set;}

        internal ProtectorAuthenticationSession AuthenticationSession { get; private set; }

        public NgcContainerESS(string path, IIumDecrypt decryption, IEnumerable<DecryptedCredential> decryptedCredentials,
            IMasterKeyProvider masterKeyProvider, BaseOptions options) : base(masterKeyProvider, decryptedCredentials, options) {

            using (var ctx = Utils.Impersonate("SYSTEM")) {
                var container = JsonSerializer.Deserialize<JsonElement>(
                    File.ReadAllText(System.IO.Path.Combine(path, "Container.json")));
                Path = path;
                Id = new Guid(container.GetProperty("id").GetString());
                Sid = new Sid(container.GetProperty("sid").GetString());
                TrustLevel = (NgcContainerTrustLevel)container.GetProperty("trustLevel").GetInt32();
                Decryption = decryption;
                
                var encProperties = Convert.FromBase64String(
                    container.GetProperty("protectedProperties").GetProperty("encryptedCbor").GetString());

                if (decryption != null) {
                    ProtectedProperties = Cbor.Deserialize<ProtectedProperties>(decryption.Decrypt(encProperties));
                }

                Protectors = NgcProtectorESS.GetUserProtectors(this).ToArray();
                Keys = NgcKeyESS.GetNgcKeys(this).ToArray();

                var recoveryProtector = Protectors.FirstOrDefault(p => p is RecoveryProtectorESS);
                if (recoveryProtector != null)
                {
                    RecoveryKey = ((RecoveryProtectorESS)recoveryProtector).EncryptedRecoveryKey;
                }
            }        
        }

        public override INgcProtector GetFirstDecryptedProtector() {
            if (AuthenticationSession != null)
                return AuthenticationSession.Protector;

            foreach (var protector in Protectors) {
                if(protector.Authenticate())
                    return protector;           
            }
            return null;
        }

        internal INgcProtector GetFirstDecryptedProtector(IProtectorAuthenticator authenticator) {
            if (AuthenticationSession != null)
                return AuthenticationSession.Protector;
            if (authenticator == null)
                return GetFirstDecryptedProtector();

            var candidates = Protectors.OfType<NgcProtectorESS>().ToList();
            if (!string.IsNullOrWhiteSpace(Options.RecoveryBlob) &&
                !candidates.OfType<RecoveryProtectorESS>().Any()) {
                // AddProtector(Recovery) updates NgcIso's in-memory container.
                // The raw blob can therefore authenticate it even when the
                // VTL0 Protectors.json has no recovery metadata entry.
                candidates.Add(new RecoveryProtectorESS(this));
            }

            foreach (var protector in candidates) {
                if (!protector.IsValid || !authenticator.CanAuthenticate(protector))
                    continue;

                ProtectorAuthenticationSession session;
                try {
                    session = authenticator.Authenticate(protector);
                } catch (Exception exception) {
                    if (Options.Verbose)
                        Console.WriteLine($"[!] {authenticator.Name} failed for {protector.ProtectorType}: {exception.Message}");
                    continue;
                }
                if (session == null)
                    continue;

                AuthenticationSession = session;
                return protector;
            }
            return null;
        }

        internal void DisposeAuthentication() {
            AuthenticationSession?.Dispose();
            AuthenticationSession = null;
        }
    }
}
