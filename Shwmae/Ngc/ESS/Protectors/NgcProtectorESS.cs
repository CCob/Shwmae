using System;
using System.Collections.Generic;
using System.Dynamic;
using System.IO;
using System.Linq;
using System.Text.Json;
using Dahomey.Cbor;
using Shwmae.Ngc.ESS.Keys;
using Shwmae.Ngc.Interface;
using Shwmae.Ngc.Interface.Protectors;
using Shwmae.VBS;

namespace Shwmae.Ngc.ESS.Protectors {
    internal abstract class NgcProtectorESS : INgcProtector {

        public NgcContainerGeneric User { get; private set; }

        public SecretStore SecretStore { get; protected set; }

        public abstract ProtectorType ProtectorType { get; }

        public abstract bool Authenticate();

        public abstract bool IsValid { get; protected set; }

        public NgcProtectorESS(NgcContainerESS user, JsonElement protectorObject) {
            User = user;
        }

        protected virtual void ReadSecretStore(byte[] blob) {
            SecretStore = Cbor.Deserialize<SecretStore>(blob);

            var userESS = (NgcContainerESS)User;
            if (userESS.Decryption != null && !string.IsNullOrEmpty(SecretStore.SEK.KEK)) {
                var key = userESS.Decryption.Decrypt(Convert.FromBase64String(SecretStore.SEK.KEK));
            }
        }

        protected virtual void ReadEncryptedSecretStore() {

        }

        public static IEnumerable<INgcProtector> GetUserProtectors(NgcContainerESS user) {

            IDictionary<string, dynamic> protectors = JsonSerializer.Deserialize<ExpandoObject>(File.ReadAllText(Path.Combine(user.Path, "Protectors.json")));

            return protectors.Select(protector => {
                switch (protector.Key) {
                    case "pin":
                        return new PinProtectorESS(user, (JsonElement)protector.Value);
                    case "bio":
                        return new BioProtectorESS(user, protector.Value);
                    case "recovery":
                        return new RecoveryProtectorESS(user, protector.Value);
                    case "pba":
                        return new PbaProtectorESS(user, protector.Value) as INgcProtector;
                    default:
                        throw new NotSupportedException($"Protector type {protector.Key} not currently supported");
                }
            });                                 
        }
    }
}
