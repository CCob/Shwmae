using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Shwmae.Ngc.ESS.Keys {
    internal class EncryptedKey {
        public string encryptedCbor { get; set; }
        public int type { get; set; }
        public int version { get; set; }
    }
}
