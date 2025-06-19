using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Tpm2Lib;

namespace Shwmae.TPM {


    public class Tpm2bStructure {
        public ushort Size;
        public byte[] Buffer;

        public byte[] ToBytes() {
            return BitConverter.GetBytes(Size).Reverse().Concat(Buffer).ToArray();
        }
    }

    public class PCPBlob {

        public static Tpm2bStructure ReadTpm2bStructure(BinaryReader reader) {
            var sizeBytes = reader.ReadBytes(sizeof(ushort));
            if (sizeBytes.Length != sizeof(ushort))
                throw new EndOfStreamException("TPM2B size is truncated");

            ushort size = (ushort)((sizeBytes[0] << 8) | sizeBytes[1]);
            byte[] buffer = reader.ReadBytes(size);
            if (buffer.Length != size)
                throw new EndOfStreamException($"TPM2B buffer is truncated (expected {size}, got {buffer.Length})");

            return new Tpm2bStructure { Size = size, Buffer = buffer };
        }       

        public TpmPublic Public { get; private set; }

        public TpmPrivate Private { get; private set; }

        public bool? FixedTpm => Public == null
            ? (bool?)null
            : Public.objectAttributes.HasFlag(ObjectAttr.FixedTPM);

        public bool? FixedParent => Public == null
            ? (bool?)null
            : Public.objectAttributes.HasFlag(ObjectAttr.FixedParent);

        public bool? Exportable => FixedTpm.HasValue && FixedParent.HasValue
            ? !FixedTpm.Value && !FixedParent.Value
            : (bool?)null;

        public string ParseError { get; private set; }

        public PCPBlob(byte[] blob) {
            using (var ms = new MemoryStream(blob)) {
                using (var reader = new BinaryReader(ms)) {
                    try {
                        var magic = reader.ReadUInt32();
                        var header_size = reader.ReadInt32();                        
                        var version = reader.ReadUInt32();
                        var flags = reader.ReadUInt32();
                        var public_size = reader.ReadInt32();
                        var private_size = reader.ReadInt32();
                        ms.Position = header_size;
                      
                        var publicBytes = reader.ReadBytes(public_size);
                        if (publicBytes.Length != public_size)
                            throw new EndOfStreamException("TPM2B_PUBLIC is truncated");

                        using (var publicReader = new BinaryReader(new MemoryStream(publicBytes))) {
                            var publicArea = ReadTpm2bStructure(publicReader);
                            if (publicReader.BaseStream.Position != publicReader.BaseStream.Length)
                                throw new FormatException("TPM2B_PUBLIC contains trailing data");

                            Public = Marshaller.FromTpmRepresentation<TpmPublic>(publicArea.Buffer);
                        }

                        Private = Marshaller.FromTpmRepresentation<TpmPrivate>(reader.ReadBytes(private_size));
                                      
                    } catch (Exception ex) {
                        ParseError = ex.Message;
                    }
                }
            }
        }
    }
}



