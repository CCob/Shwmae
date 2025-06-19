using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Shwmae.Ngc.Original.Protectors;

namespace Shwmae.Ngc.Interface.Protectors {
    internal interface IPinProtector {

        public PinType PinType { get; }
        public int PinLength { get;  }
        public string Provider { get;  }
        public string DecryptKeyId { get; }
        //public override ProtectorType ProtectorType => ProtectorType.Pin;
        public string Hash { get;  }
        public bool IsSoftware { get;  }

    }
}
