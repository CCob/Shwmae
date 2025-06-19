using Shwmae.Ngc.ESS.Protectors;
using Shwmae.Ngc.Interface.Protectors;

namespace Shwmae.Ngc.ESS.Authentication {
    internal sealed class RecoveryProtectorAuthenticator : NgcIsoProtectorAuthenticator<RecoveryProtectorESS> {
        readonly string recoveryToken;

        public override string Name => "Recovery";

        protected override ProtectorType RpcProtectorType => ProtectorType.Recovery;

        internal RecoveryProtectorAuthenticator(string recoveryToken) {
            this.recoveryToken = recoveryToken;
        }

        protected override bool CanAuthenticate(RecoveryProtectorESS protector) {
            return !string.IsNullOrEmpty(recoveryToken) &&
                !string.IsNullOrEmpty(protector.EncryptedRecoveryKey);
        }

        protected override byte[] GetAuthenticationData(RecoveryProtectorESS protector) {
            return protector.User.DecryptRecoveryKey(recoveryToken);
        }
    }
}
