using Shwmae.Ngc.Interface;
using Shwmae.Ngc.Interface.Protectors;

namespace Shwmae.Ngc.ESS.Protectors {
    internal class PbaProtectorESS : INgcProtector {

        public ProtectorType ProtectorType => ProtectorType.PreBoot;

        public NgcContainerGeneric User => throw new System.NotImplementedException();

        public bool IsValid => false;

        public PbaProtectorESS(NgcContainerESS user, dynamic value) {
        }

        public bool Authenticate() {
            return false;
        }
    }
}