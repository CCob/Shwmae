using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Shwmae.Fido2;

namespace Shwmae.Ngc.Interface.Keys {
    internal interface IPassKey : INgcKey {

        public string RpId { get; }
        public string UserName { get;  }
        public string DisplayName { get;  }
        public byte[] UserId { get;  }
        public byte[] PublicKey { get;  }
        public byte[] CredentialId { get;  }
        public byte[] Icon { get;  }
        public uint SignCount { get; }

        public PublicKeyCredential SignAssertion(byte[] challenge, string origin);
    }
}
