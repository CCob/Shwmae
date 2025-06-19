using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading.Tasks;

namespace Shwmae.Ngc.ESS.Keys {
    internal class AuthContext {

        public byte[] IV { get; private set; }

        public byte[] PublicKey { get; private set; }

        public byte[] PrivateKey { get; private set; }

        public int Unknown1 { get; private set; }

        public int Unknown2 { get; private set; }

        public AuthContext(byte[] blob) {
            var reader = new BinaryReader(new MemoryStream(blob));
            IV = reader.ReadBytes(16);                               
            PrivateKey = ReadLengthPrefixedBytes(reader);
            PublicKey = ReadLengthPrefixedBytes(reader);
            Unknown1 = IPAddress.NetworkToHostOrder(reader.ReadInt32());
            Unknown1 = reader.ReadInt32();
        }

        byte[] ReadLengthPrefixedBytes(BinaryReader reader) {
            var size = reader.ReadInt16();
            size = IPAddress.NetworkToHostOrder(size);
            reader.BaseStream.Position -= 2;
            return reader.ReadBytes(size+2);
        }
    }
}
