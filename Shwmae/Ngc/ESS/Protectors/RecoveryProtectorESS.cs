using System;
using System.Dynamic;
using System.Text.Json;
using Shwmae.Ngc.Interface.Protectors;
using Shwmae.Ngc.Original.Protectors;
using Shwmae.VBS;

namespace Shwmae.Ngc.ESS.Protectors {
    internal class RecoveryProtectorESS : NgcProtectorESS, INgcProtector {

        public override ProtectorType ProtectorType => ProtectorType.Recovery;

        public override bool IsValid { get; protected set; } = true;

        public string EncryptedRecoveryKey { get; private set; }

        internal RecoveryProtectorESS(NgcContainerESS user) : base(user, default) {
        }

        public RecoveryProtectorESS(NgcContainerESS user, JsonElement recoveryElement) : base (user, recoveryElement) {

            dynamic recoveryProtector = recoveryElement.Deserialize<ExpandoObject>();
          
            EncryptedRecoveryKey = recoveryProtector.encryptedRecoveryKey.ToString();

            if (string.IsNullOrEmpty(EncryptedRecoveryKey))
                return;

            var encSecretStore = Convert.FromBase64String(((JsonElement)recoveryProtector.secretStore).GetProperty("encryptedCbor").ToString());

            if (user.Decryption != null) {
                ReadSecretStore(user.Decryption.Decrypt(encSecretStore));
            }
        }

        public override bool Authenticate() {
            return false;
        }
    }
}
