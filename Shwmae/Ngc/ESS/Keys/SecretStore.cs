using Dahomey.Cbor.Attributes;
using Dahomey.Cbor.Serialization.Conventions;
using Shwmae.VBS;

namespace Shwmae.Ngc.ESS.Keys {

    [CborNamingConvention(typeof(CamelCaseNamingConvention))]
    internal class SecretStore {
        public SecretStoreSecrets Secrets { get; set; }
        public bool IsDecrypted => SEK.DecryptedPrivKey != null ;
        [CborProperty("sek")]
        public SoftwareKeyMaterial SEK { get; set; }

        private void DecryptSecrets() {
            Secrets.SoftwareCacheUnderLockSecret.Software.Decrypt(SEK.DecryptedPrivKey);
            Secrets.SoftwareCacheNoneSecret.Software.Decrypt(SEK.DecryptedPrivKey);
            Secrets.SoftwareCacheWhenUnlockedSecret.Software.Decrypt(SEK.DecryptedPrivKey);
        }

        public void DecryptSecretStoreKeys(byte[] key, byte[] iv, IIumDecrypt decrypt) {
            SEK.Decrypt(key, iv, decrypt);
            DecryptSecrets();
        }

        public void DecryptSecretStoreKeys(IIumDecrypt decrypt) {
            SEK.Decrypt(decrypt);
            DecryptSecrets();
        } 
    }
}
