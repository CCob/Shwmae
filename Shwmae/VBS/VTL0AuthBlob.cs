using System.Runtime.InteropServices;

namespace Shwmae.VBS {

    [StructLayout(LayoutKind.Sequential, Pack=1)]
    internal class VTL0AuthBlob {
        public int Unknown0;
        [MarshalAs(UnmanagedType.ByValArray, ArraySubType = UnmanagedType.U1, SizeConst = 0x22)]
        public byte[] KeyName;
        public ushort Padding1;
        public ulong TbsHandle;
        public uint AuthHandle;
        [MarshalAs(UnmanagedType.ByValArray, ArraySubType = UnmanagedType.U1, SizeConst = 0x1c)]
        public byte[] Padding2 = new byte[0x1c];
    }
}
