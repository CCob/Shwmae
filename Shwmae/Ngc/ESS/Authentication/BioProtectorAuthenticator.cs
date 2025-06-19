using Shwmae.Ngc.ESS.Protectors;
using Shwmae.Ngc.Interface.Protectors;

namespace Shwmae.Ngc.ESS.Authentication {
    internal sealed class BioProtectorAuthenticator : NgcIsoProtectorAuthenticator<BioProtectorESS> {
        public override string Name => "Biometric fallback secret";

        protected override ProtectorType RpcProtectorType => ProtectorType.Bio;

        protected override byte[] GetAuthenticationData(BioProtectorESS protector) {
            return protector.GetAuthenticationData();
        }
    }
}
