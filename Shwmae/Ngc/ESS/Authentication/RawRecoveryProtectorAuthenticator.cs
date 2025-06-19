using System;
using Shwmae.Ngc.ESS.Protectors;
using Shwmae.Ngc.Interface.Protectors;
using Shwmae.VBS;

namespace Shwmae.Ngc.ESS.Authentication {
    internal sealed class RawRecoveryProtectorAuthenticator : NgcIsoProtectorAuthenticator<RecoveryProtectorESS> {
        readonly string recoveryBlob;

        public override string Name => "Recovery blob";

        protected override ProtectorType RpcProtectorType => ProtectorType.Recovery;

        internal RawRecoveryProtectorAuthenticator(string recoveryBlob) {
            this.recoveryBlob = recoveryBlob;
        }

        protected override bool CanAuthenticate(RecoveryProtectorESS protector) {
            return !string.IsNullOrWhiteSpace(recoveryBlob);
        }

        protected override byte[] GetAuthenticationData(RecoveryProtectorESS protector) {
            try {
                return RecoveryBlobBundle.Decode(recoveryBlob).AuthenticationBlob;
            } catch (System.IO.InvalidDataException exception) {
                throw new InvalidOperationException(exception.Message, exception);
            }
        }
    }
}
