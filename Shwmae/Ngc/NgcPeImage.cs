using System;
using System.IO;
using System.Text;

namespace Shwmae.Ngc {
    internal static class NgcPeImage {
        const uint CodeViewSignature = 0x53445352;
        const ushort ImageFileMachineAmd64 = 0x8664;
        const ushort ImageFileMachineArm64 = 0xAA64;

        internal static NgcPdbIdentity ReadPdbIdentity(string imagePath) {
            var image = ReadImage(imagePath);
            int pe = ReadPeOffset(image);
            int optional = checked(pe + 24);
            if (ReadUInt16(image, optional) != 0x20B)
                throw new InvalidDataException($"'{imagePath}' is not a PE32+ image");

            int debugDirectory = checked(optional + 112 + (6 * 8));
            uint debugRva = ReadUInt32(image, debugDirectory);
            uint debugSize = ReadUInt32(image, debugDirectory + 4);
            if (debugRva == 0 || debugSize < 28 || debugSize > 0x10000 ||
                debugSize % 28 != 0) {
                throw new InvalidDataException($"'{imagePath}' has an invalid debug directory");
            }

            int debugOffset = RvaToFileOffset(image, pe, debugRva,
                checked((int)debugSize));
            for (int offset = 0; offset < debugSize; offset += 28) {
                int entry = checked(debugOffset + offset);
                if (ReadUInt32(image, entry + 12) != 2)
                    continue;
                uint codeViewSize = ReadUInt32(image, entry + 16);
                uint codeViewOffset = ReadUInt32(image, entry + 24);
                if (codeViewSize < 25 || codeViewSize > 0x10000 ||
                    codeViewOffset > image.Length - codeViewSize) {
                    continue;
                }
                int cv = checked((int)codeViewOffset);
                if (ReadUInt32(image, cv) != CodeViewSignature)
                    continue;

                var guidBytes = new byte[16];
                Buffer.BlockCopy(image, cv + 4, guidBytes, 0, guidBytes.Length);
                int nameStart = cv + 24;
                int nameEnd = nameStart;
                int maximum = checked(cv + (int)codeViewSize);
                while (nameEnd < maximum && image[nameEnd] != 0)
                    nameEnd++;
                string pdbName = Path.GetFileName(Encoding.UTF8.GetString(image,
                    nameStart, nameEnd - nameStart));
                if (string.IsNullOrWhiteSpace(pdbName))
                    throw new InvalidDataException($"'{imagePath}' has no PDB name");
                return new NgcPdbIdentity(new Guid(guidBytes),
                    ReadUInt32(image, cv + 20), pdbName);
            }
            throw new InvalidDataException($"'{imagePath}' has no supported CodeView record");
        }

        internal static string ReadArchitecture(string imagePath) {
            var image = ReadImage(imagePath);
            int pe = ReadPeOffset(image);
            switch (ReadUInt16(image, pe + 4)) {
                case ImageFileMachineAmd64:
                    return "Amd64";
                case ImageFileMachineArm64:
                    return "Arm64";
                default:
                    return $"0x{ReadUInt16(image, pe + 4):X4}";
            }
        }

        static byte[] ReadImage(string path) {
            var info = new FileInfo(path);
            if (!info.Exists)
                throw new FileNotFoundException("PE image was not found", path);
            if (info.Length < 0x100 || info.Length > 128L * 1024 * 1024)
                throw new InvalidDataException($"'{path}' has an invalid image size");
            return File.ReadAllBytes(path);
        }

        static int ReadPeOffset(byte[] image) {
            if (ReadUInt16(image, 0) != 0x5A4D)
                throw new InvalidDataException("Invalid DOS signature");
            int pe = ReadInt32(image, 0x3C);
            if (pe < 0x40 || pe > image.Length - 0x108 ||
                ReadUInt32(image, pe) != 0x00004550) {
                throw new InvalidDataException("Invalid PE header");
            }
            return pe;
        }

        static int RvaToFileOffset(byte[] image, int pe, uint rva, int length) {
            ushort sections = ReadUInt16(image, pe + 6);
            ushort optionalSize = ReadUInt16(image, pe + 20);
            int table = checked(pe + 24 + optionalSize);
            for (int index = 0; index < sections; index++) {
                int section = checked(table + (index * 40));
                if (section > image.Length - 40)
                    break;
                uint virtualSize = ReadUInt32(image, section + 8);
                uint virtualAddress = ReadUInt32(image, section + 12);
                uint rawSize = ReadUInt32(image, section + 16);
                uint rawOffset = ReadUInt32(image, section + 20);
                uint mappedSize = Math.Max(virtualSize, rawSize);
                if (rva < virtualAddress || (ulong)rva + (ulong)length >
                    (ulong)virtualAddress + mappedSize) {
                    continue;
                }
                ulong result = (ulong)rawOffset + (rva - virtualAddress);
                if (result + (ulong)length > (ulong)image.Length)
                    break;
                return checked((int)result);
            }
            throw new InvalidDataException($"RVA 0x{rva:X} is not file-backed");
        }

        static ushort ReadUInt16(byte[] data, int offset) {
            Ensure(data, offset, 2);
            return BitConverter.ToUInt16(data, offset);
        }

        static uint ReadUInt32(byte[] data, int offset) {
            Ensure(data, offset, 4);
            return BitConverter.ToUInt32(data, offset);
        }

        static int ReadInt32(byte[] data, int offset) {
            Ensure(data, offset, 4);
            return BitConverter.ToInt32(data, offset);
        }

        static void Ensure(byte[] data, int offset, int length) {
            if (offset < 0 || length < 0 || offset > data.Length - length)
                throw new InvalidDataException("PE structure is outside the image");
        }
    }
}
