using Tpm2Lib;

namespace Shwmae.TPM {
    internal class TpmUtils {
        public static TpmHandle WindowsRSASRK = new TpmHandle(0x81000001);
        public static TpmHandle WindowsECCSRK = new TpmHandle(0x81000009);
    }
}
