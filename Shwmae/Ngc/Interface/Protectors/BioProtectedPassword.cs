using System;
using System.IO;
using BCrypt;

namespace Shwmae.Ngc.Interface.Protectors {

    public class BioProtectedPassword {
        public BioEncryptionType Type;
        public byte[] AesNonce;
        public byte[] AesEncKeys;
        public byte[] AesTag;
        public byte[] AesAuthData;

        public BioProtectedPassword(byte[] blob) {

            var reader = new BinaryReader(new MemoryStream(blob));
            Type = (BioEncryptionType)reader.ReadUInt32();

            if (Type == BioEncryptionType.Aes) {
                var authDataLen = reader.ReadInt32();
                var nonceLen = reader.ReadInt32();
                var encBioKeyLen = reader.ReadInt32();
                var tagLen = reader.ReadInt32();
                AesNonce = reader.ReadBytes(nonceLen);
                AesEncKeys = reader.ReadBytes(encBioKeyLen);
                AesTag = reader.ReadBytes(tagLen);
                reader.BaseStream.Seek(0, SeekOrigin.Begin);
                AesAuthData = reader.ReadBytes(authDataLen);
            }
        }

        public byte[] Decrypt(byte[] secret) {

            if (Type == BioEncryptionType.Aes) {
                return BCryptInterop.GcmDecrypt(AesEncKeys, secret, AesNonce, AesTag, AesAuthData);
            }else {
                throw new NotSupportedException();
            }
        }
    }           
    
}
