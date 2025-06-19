using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Shwmae.Ngc.Interface.Protectors {

    public enum BioEncryptionType {
        Aes = 1,
        Tpm = 2
    }

    internal interface IBioProtector : INgcProtector {
        public BioEncryptionType BioEncryptionType { get; }
        public byte[] AesAuthData { get;  }
        public byte[] AesTag { get; }
        public byte[] AesNonce { get; }
        public byte[] AesEncBioKeys { get; }
    }
}
