using System.IO;

namespace Shwmae.Ngc.ESS.Keys {
    internal class AesKey {

        public byte[] Key {  get; private set; }

        public AesKey(DecryptedKey decryptedKey) {

            var reader = new BinaryReader(new MemoryStream(decryptedKey.Key));
            var magic = reader.ReadInt32();
            var version = reader.ReadInt32();
            var keySize = reader.ReadInt32();
            Key = reader.ReadBytes(keySize);
        }
    }
}
