using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using BCrypt;

namespace Shwmae.VBS {
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal struct IumCryptoBlob {
        public uint TotalLength;
        public uint Padding;
        public uint MetadataLength;
        public uint HeaderLength;
        public uint Version;
        public uint One0One;
        public uint KeyId;
        public byte[] Ctx;
        public byte[] Tag;
        public IUM_AUTH_DATA AuthData;
        public byte[] EncryptedData;

        public IumCryptoBlob(byte[] data) {
            var reader = new BinaryReader(new MemoryStream(data));
            TotalLength = reader.ReadUInt32();
            Padding = reader.ReadUInt32();
            MetadataLength = reader.ReadUInt32();
            HeaderLength = reader.ReadUInt32();
            Version = reader.ReadUInt32();
            One0One = reader.ReadUInt32();
            KeyId = reader.ReadUInt32();
            Ctx = reader.ReadBytes(32);
            Tag = reader.ReadBytes(16);
            AuthData = new IUM_AUTH_DATA(MetadataLength, reader);
            EncryptedData = reader.ReadBytes((int)AuthData.EncryptedBlobLength);
        }

        public byte[] Decrypt(byte[] masterKey) {
            var masterKeyHandle = BCryptInterop.ImportIUMMasterKey(masterKey);
            var authData = AuthData.ToBytes();
            var derivedKey = BCryptInterop.DeriveIUMKey(masterKeyHandle, Ctx); 
            var encKey = BCryptInterop.ImportIUMKey(derivedKey);
            return BCryptInterop.DecryptIUMData(derivedKey, EncryptedData, Tag, authData);
        }
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal struct IUM_AUTH_DATA {
        public uint TrustletId;
        public byte[] Padding;
        public uint Vtl;
        public uint EncryptedBlobLength;
        public byte[] MetaData;

        public IUM_AUTH_DATA(uint metadataLen, BinaryReader binaryReader) {
            TrustletId = binaryReader.ReadUInt32();
            Padding = binaryReader.ReadBytes(12);
            Vtl = binaryReader.ReadUInt32();
            EncryptedBlobLength = binaryReader.ReadUInt32();
            MetaData = binaryReader.ReadBytes((int)metadataLen);
        }

        public byte[] ToBytes() {
            var writer = new BinaryWriter(new MemoryStream());
            writer.Write(TrustletId);
            writer.Write(Padding);
            writer.Write(Vtl);
            writer.Write(EncryptedBlobLength);
            writer.Write(MetaData);
            return ((MemoryStream)writer.BaseStream).ToArray();
        }    
    }
}
