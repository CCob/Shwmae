using System.IO;
using BCrypt;
using Shwmae.Ngc.Interface.Protectors;

namespace Shwmae.Ngc.Original.Protectors {


    public class BioProtector : NgcProtector, IBioProtector
    {
        public byte[] AesAuthData => bioProtectedPassword.AesAuthData;
        public byte[] AesTag => bioProtectedPassword.AesTag;
        public byte[] AesNonce => bioProtectedPassword.AesNonce;
        public byte[] AesEncBioKeys => bioProtectedPassword.AesEncKeys;
        public override bool IsValid { get; protected set; } = true;
        public BioEncryptionType BioEncryptionType => bioProtectedPassword.Type;

        BioProtectedPassword bioProtectedPassword;

        public BioProtector(NgcContainer user, string path) : base(user, path){
            bioProtectedPassword = new BioProtectedPassword(EncryptedProtector);              
        }

        public override ProtectorType ProtectorType => ProtectorType.Bio;

        public override bool Authenticate() {
            //TODO: get secret from decrypted credentials store
            byte[] secret = null;
            var reader = new BinaryReader(new MemoryStream(bioProtectedPassword.Decrypt(secret)));
            reader.ReadBytes(0x48); //skip unknown header
            ParsePinKeys(reader);
            return true;
        }
    }
}
