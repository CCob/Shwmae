using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Shwmae.Ngc.Interface.Protectors {

    public enum ProtectorType {
        Unknown,
        Pin = 1,
        Bio = 2,
        Recovery = 3,
        PreBoot = 5,
        CompanionDevice = 6,
        SecureBio = 7
    }

    public interface INgcProtector {

        public NgcContainerGeneric User { get; }

        public abstract ProtectorType ProtectorType { get; }

        public abstract bool Authenticate();

        bool IsValid { get; }
    }
}
