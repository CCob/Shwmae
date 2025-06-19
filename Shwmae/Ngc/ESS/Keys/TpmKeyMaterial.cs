using System;
using Dahomey.Cbor.Attributes;
using Dahomey.Cbor.Serialization.Conventions;
using Shwmae.VBS;

namespace Shwmae.Ngc.ESS.Keys {

    [CborNamingConvention(typeof(CamelCaseNamingConvention))]
    internal class TpmKeyMaterial : SoftwareKeyMaterial {
        [CborProperty("vtl1AuthBlob")]
        public string VTL1AuthBlob { get; private set; }
        public string PolicyDigest { get; private set; }

        [CborProperty("kspKey")]
        public string KSPKey { get; private set; }

        public VTL1AuthBlob DecryptedVTL1AuthBlob { get; private set; }

        public override void Decrypt(byte[] key) {
            base.Decrypt(key);
            DecryptedVTL1AuthBlob = new VTL1AuthBlob(Utils.AesDecrypt(Convert.FromBase64String(VTL1AuthBlob), DecryptedKEK, Convert.FromBase64String(IV)));
        }
    }
}
