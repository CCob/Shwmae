using System.Text;
using Shwmae.Ngc.ESS.Protectors;
using Shwmae.Ngc.Interface.Protectors;

namespace Shwmae.Ngc.ESS.Authentication {
    internal sealed class PinProtectorAuthenticator : NgcIsoProtectorAuthenticator<PinProtectorESS> {
        readonly string pin;

        public override string Name => "PIN";

        protected override ProtectorType RpcProtectorType => ProtectorType.Pin;

        internal PinProtectorAuthenticator(string pin) {
            this.pin = pin;
        }

        protected override bool CanAuthenticate(PinProtectorESS protector) {
            return !string.IsNullOrEmpty(pin);
        }

        protected override byte[] GetAuthenticationData(PinProtectorESS protector) {
            return Encoding.UTF8.GetBytes(pin);
        }
    }
}
