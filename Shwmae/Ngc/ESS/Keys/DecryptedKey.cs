using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace Shwmae.Ngc.ESS.Keys {
    internal class DecryptedKey {
        public uint HeaderLength { get; private set; }
        public int KeyLength { get; private set; }
        public byte[] Key { get; private set; }

        public DecryptedKey(byte[] decryptedBlob) {
            var reader = new BinaryReader(new MemoryStream(decryptedBlob));
            HeaderLength = reader.ReadUInt32();
            reader.ReadBytes(12);
            KeyLength = reader.ReadInt32();
            reader.BaseStream.Position = HeaderLength;
            Key = reader.ReadBytes(KeyLength);
        }
    }
}
