using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;

namespace Shwmae.VBS {
    internal class IumDecryptLocalKey : IIumDecrypt {

        Dictionary<uint, byte[]> LocalKeys = new Dictionary<uint, byte[]>();

        public IumDecryptLocalKey(IEnumerable<string> localKeys) {
            foreach (var item in localKeys.Select(localKey => ParseLocalKey(localKey))) {
                LocalKeys[item.Key] = item.Value;              
            };                                                                
        }

        KeyValuePair<uint, byte[]> ParseLocalKey(string localKey) {
            var parts = localKey.Split(':');
            if (parts.Length != 2) {
                throw new FormatException($"Local key format {localKey} is incorrect, should be keyid:hexkey");
            }

            try {
                int keyId = int.Parse(parts[0]);
                return new KeyValuePair<uint, byte[]>(uint.Parse(parts[0]), parts[1].FromHex());
            } catch (FormatException) {
                throw new FormatException($"Local key format {localKey} is incorrect, should be keyid:hexkey");
            }
        }

        public byte[] Decrypt(byte[] data) {

            var blob = new IumCryptoBlob(data);

            if (!LocalKeys.ContainsKey(blob.KeyId)) {
                throw new CryptographicException($"Local key with ID {blob.KeyId} not available");
            }

            return blob.Decrypt(LocalKeys[blob.KeyId]);            
        }
    }
}
