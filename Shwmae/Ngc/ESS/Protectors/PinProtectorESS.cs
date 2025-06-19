using System;
using System.Dynamic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Shwmae.Ngc.ESS.Keys;
using Shwmae.Ngc.Interface.Protectors;
using Shwmae.Ngc.Original.Protectors;
using Shwmae.TPM;
using Shwmae.VBS;
using Tpm2Lib;

namespace Shwmae.Ngc.ESS.Protectors {
    internal class PinProtectorESS : NgcProtectorESS , IPinProtector {

        public override ProtectorType ProtectorType => ProtectorType.Pin;

        public PinType PinType { get; set; }

        public int PinLength {  get; set; }
        public string Provider => "VBS";

        public string DecryptKeyId => null;

        public string Hash => null;

        public bool IsSoftware => false;

        public override bool IsValid { get; protected set; } = true;

        NgcContainerESS user;

        public PinProtectorESS(NgcContainerESS user, JsonElement protectorObject) : base(user, protectorObject) {

            this.user = user;
            dynamic pinProtector = protectorObject.Deserialize<ExpandoObject>();
 
            if ((pinProtector.characteristics.GetInt64() & 0xffff) == 3) {
                PinType = PinType.Numeric;
            } else {
                PinType = PinType.Passcode;
            }

            if (PinType == PinType.Numeric) {
                PinLength = (int)(pinProtector.characteristics.GetInt32() >> 16) & 0xf;
            }

            var encSecretStore =Convert.FromBase64String(((JsonElement)pinProtector.secretStore).GetProperty("encryptedCbor").ToString());
            
            if(user.Decryption != null) {
                ReadSecretStore(user.Decryption.Decrypt(encSecretStore));      
            }
        }
        public override bool Authenticate() {

            if (string.IsNullOrEmpty(User.Options.PIN))
                return false;

            if (SecretStore != null && user.Decryption != null) {

                var device = new TbsDevice();
                device.Connect();
                var tpm = new Tpm2(device);

                //PIN AuthContext is TPM sealed data where the auth data is SHA256(UTF8(pin))
                var authContext = new AuthContext(Convert.FromBase64String(SecretStore.SEK.AuthContext));
                var pub = Marshaller.FromTpmRepresentation<TpmPublic>(authContext.PublicKey.Skip(2).ToArray());
                var priv = Marshaller.FromTpmRepresentation<TpmPrivate>(authContext.PrivateKey);
                var pinSealedKey = tpm.Load(TpmUtils.WindowsRSASRK, priv, pub);
                AesKey pinKey;

                try {
                    pinSealedKey.Auth = SHA256.Create().ComputeHash(Encoding.UTF8.GetBytes(User.Options.PIN));
                    pinKey = new AesKey(new DecryptedKey(tpm.Unseal(pinSealedKey)));
                } catch (Exception) {
                    return false;
                }

                //The SecretStore SEK key is then decrypted using the unsealed PIN tied blob
                SecretStore.DecryptSecretStoreKeys(pinKey.Key, authContext.IV, user.Decryption);
                return true;
            }

            return false;
        }    
    }
}
