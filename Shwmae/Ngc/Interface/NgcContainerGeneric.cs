using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http.Headers;
using System.Net.Http;
using System.Text;
using DPAPI;
using NtCoreLib;
using Shwmae.Ngc.Interface.Keys;
using Shwmae.Ngc.Interface.Protectors;
using Shwmae.Vault;
using Newtonsoft.Json;
using NtCoreLib.Security.Authorization;

namespace Shwmae.Ngc.Interface {
    public enum NgcContainerFormat {
        Legacy,
        Modern
    }

    public enum NgcContainerTrustLevel {
        None = 0,
        Vsm = 1
    }

    [Flags]
    public enum NgcContainerFlags {
        None = 0,
        BioProtectedPassword = 1,
        SecureBioForeignImport = 2,
        PrintSwap = SecureBioForeignImport,
        PrintForge = SecureBioForeignImport
    }

    public abstract class NgcContainerGeneric {

        public Guid Id { get; protected set; }

        public Sid Sid { get; protected set; }

        public string Provider { get; protected set; }

        public string RecoveryKey { get; protected set; }

        public IEnumerable<INgcProtector> Protectors { get; protected set; }

        public IEnumerable<INgcKey> Keys { get; protected set; }

        public string Path { get; protected set; }

        public abstract NgcContainerFormat Format { get; }

        public abstract NgcContainerTrustLevel TrustLevel { get; }

        public bool IsEssProtected => TrustLevel == NgcContainerTrustLevel.Vsm;

        public virtual NgcContainerFlags Flags {
            get {
                var flags = NgcContainerFlags.None;
                if (Protectors != null && Protectors.Any(protector =>
                    protector is IBioProtector && protector.IsValid)) {
                    flags |= NgcContainerFlags.BioProtectedPassword;
                }
                return flags;
            }
        }

        public abstract INgcProtector GetFirstDecryptedProtector();

        public IMasterKeyProvider MasterKeyProvider { get; private set; }
        public IEnumerable<DecryptedCredential> DecryptedCredentials { get; private set; }
        public BaseOptions Options { get; private set; }

        public NgcContainerGeneric(IMasterKeyProvider masterKeyProvider, IEnumerable<DecryptedCredential> decryptedCredentials, BaseOptions options) {
            MasterKeyProvider = masterKeyProvider;
            DecryptedCredentials = decryptedCredentials;
            Options = options;
        }    

        public virtual byte[] DecryptRecoveryKey(string accessToken) {
            return Utils.DecryptRecoveryKey(RecoveryKey, accessToken);
        }
    }
}
