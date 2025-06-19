using DPAPI;
using System;
using System.IO;
using System.Text;

namespace Shwmae.TPM {
    internal class PCPFile {

        public enum PropertyId {
            Name = 0x02000000,
            EncyptedTpmKeys = 0x01000003,
            KeyType = 0x02000004,
            Magic = 0x50534B50
        }

        public string KeyName { get; private set; }

        public DPAPI_BLOB TpmKeysBlob { get; private set; }

        public string KeyType { get; private set; }

        public PCPFile(string path) {
       
            var reader = new BinaryReader(new MemoryStream(File.ReadAllBytes(path)));
            var magic = reader.ReadUInt32();

            //PKSP
            if((PropertyId)magic != PropertyId.Magic) {
                throw new FormatException("Doesn't look like a PCP file");
            }

            while(reader.BaseStream.Position < reader.BaseStream.Length) { 

                var propertyId = (PropertyId)reader.ReadUInt32();

                switch (propertyId) {
                    case PropertyId.Name:
                        KeyName = Encoding.Unicode.GetString(reader.ReadBytes(reader.ReadInt32())).Trim('\0');
                        break;
                    case PropertyId.EncyptedTpmKeys:
                        TpmKeysBlob = DPAPI_BLOB.Parse(reader.ReadBytes(reader.ReadInt32()));
                        break;
                    case PropertyId.KeyType:
                        KeyType = Encoding.Unicode.GetString(reader.ReadBytes(reader.ReadInt32())).Trim('\0');
                        break;
                    case PropertyId.Magic:
                        break;                    
                }
            }
        }
    }
}
