using Dahomey.Cbor.Attributes;
using Dahomey.Cbor.Serialization.Conventions;
using Shwmae.VBS;
using System;
using System.Security.Cryptography;

namespace Shwmae.Ngc.ESS.Keys {

    [CborNamingConvention(typeof(CamelCaseNamingConvention))]
    internal class SoftwareKeyMaterial {

        public string AuthContext { get; set; }

        public int CacheAmount { get; set; }

        public int CacheCount { get; set; }

        public int CacheTimeout { get; set; }

        public string ClientIdentity { get; set; }

        public string Counter { get; set; }

        [CborProperty("iv")]
        public string IV { get; set; }

        [CborProperty("kek")]
        public string KEK { get; set; }

        public string KeyName { get; set; }

        public string PrivKey { get; set; }

        public string PubKey { get; set; }

        public byte[] DecryptedKEK { get; private set; }

        public byte[] DecryptedPrivKey { get; private set; }

        private void DecryptKey() {
            var decryptedKey = new DecryptedKey(Utils.AesDecrypt(Convert.FromBase64String(PrivKey), DecryptedKEK, Convert.FromBase64String(IV)));
            DecryptedPrivKey = decryptedKey.Key;
        }

        //Decrypt the KEK using an RSA key. This is typical of scenarios that are not cryptographically tied
        //to the TPM, for example the SecureBioProtector from the bio protector or the Recovery protector
        public virtual void Decrypt(byte[] key) {

            var asyncKey = CngKey.Import(key, CngKeyBlobFormat.GenericPrivateBlob);
            if (asyncKey.Algorithm == CngAlgorithm.Rsa) {
                var rsa = new RSACng(asyncKey);
                DecryptedKEK = new AesKey(new DecryptedKey(rsa.Decrypt(Convert.FromBase64String(KEK), RSAEncryptionPadding.OaepSHA256))).Key;
            } else
                throw new NotSupportedException();
            
            DecryptKey();
        }

       
        //Decrypt the KEK using and intermediate AES key/iv. This is usually for 
        //scenario keys that are tied to a specific TPM tied secret, PIN protector for example or the 
        //non ESS path for the bio protector
        public virtual void Decrypt(byte[] key, byte[] iv, IIumDecrypt decrypt) {
            var intermediate = decrypt.Decrypt(Convert.FromBase64String(KEK));
            DecryptedKEK = new AesKey(new DecryptedKey(Utils.AesDecrypt(intermediate, key, iv))).Key;
            DecryptKey();
        }

        public virtual void Decrypt(IIumDecrypt decrypt) {
            DecryptedKEK = new AesKey(new DecryptedKey(decrypt.Decrypt(Convert.FromBase64String(KEK)))).Key;
            DecryptKey();
        }
    }
}
