using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Shwmae.VBS {
    internal class VTL1AuthBlob {
        public int Version { get; private set; }
        public int Length { get; private set; }

        public byte[] KeyName { get; private set; }

        public byte[] PolicyKeyPublic { get; private set; }

        public byte[] PolicyKeyPrivate { get; private set; }

        public byte[] PolicySecret { get; private set; }

        public VTL1AuthBlob(byte[] data) {
            var reader = new BinaryReader(new MemoryStream(data));

            Version = reader.ReadInt32();
            Length = reader.ReadInt32();

            reader.BaseStream.Position = 0x18;
            KeyName = reader.ReadBytes(0x22);

            reader.BaseStream.Position = 0x3c;
            var publicLen = reader.ReadInt32();
            var privateLen = reader.ReadInt32();
            var authProviderLen = reader.ReadInt32();

            reader.BaseStream.Position = 0x48;
            PolicyKeyPublic = reader.ReadBytes(publicLen);
            PolicyKeyPrivate = reader.ReadBytes(privateLen);
            PolicySecret = reader.ReadBytes(authProviderLen);            
        }
    }
}
