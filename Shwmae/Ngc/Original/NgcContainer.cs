using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using DPAPI;
using Shwmae.Vault;
using Shwmae.Ngc.Original.Protectors;
using Shwmae.Ngc.Original.Keys;
using Shwmae.Ngc.Interface;
using Shwmae.Ngc.Interface.Protectors;

namespace Shwmae.Ngc { 
  
    public class NgcContainer : NgcContainerGeneric {

        public override NgcContainerFormat Format => NgcContainerFormat.Legacy;

        public override NgcContainerTrustLevel TrustLevel => NgcContainerTrustLevel.None;

        public NgcContainer(string path, IMasterKeyProvider masterKeyProvider, IEnumerable<DecryptedCredential> decryptedCredentials, BaseOptions options) : base(masterKeyProvider, decryptedCredentials, options) {
            Path = path;
            Id = Guid.Parse(System.IO.Path.GetFileName(path));
            Sid = NtCoreLib.Security.Authorization.Sid.Parse(NgcInterop.ReadNcgFileString(System.IO.Path.Combine(path, "1.dat")));
            Provider = NgcInterop.ReadNcgFileString(System.IO.Path.Combine(path, "7.dat"));            
            Protectors = NgcProtector.GetUserProtectors(this);
            Keys = NgcKey.GetNgcKeys(this, masterKeyProvider);
            RecoveryKey = NgcInterop.ReadNcgFileString(System.IO.Path.Combine(path, "9.dat"));   
        }

        public override byte[] DecryptRecoveryKey(string accessToken) {
  
            var encryptedKey = DPAPI_BLOB.Parse(base.DecryptRecoveryKey(accessToken));

            if (MasterKeyProvider != null) {
                var masterKey = MasterKeyProvider.GetMasterKey(encryptedKey.GuidMasterKey);

                if (masterKey == null) {
                    throw new CryptographicException($"Failed to find master key with ID {encryptedKey.GuidMasterKey}");
                }

                return encryptedKey.Decrypt(masterKey.Key);

            } else {
                throw new InvalidOperationException("Cannot decrypt recovery blob without master key provider set");
            }
        }

        public override INgcProtector GetFirstDecryptedProtector() {
            foreach (var protector in Protectors) {
                if (protector.Authenticate())
                    return protector;                
            }
            return null;
        }
    }
}
