using Dahomey.Cbor.Attributes;
using Dahomey.Cbor.Serialization.Conventions;

namespace Shwmae.Ngc.ESS.Keys {

    [CborNamingConvention(typeof(CamelCaseNamingConvention))]
    internal class SecretStoreSecrets {
        [CborProperty("SoftwareCacheNoneSecret")]
        public SoftwareCache SoftwareCacheNoneSecret { get; set; }

        [CborProperty("SoftwareCacheUnderLockSecret")]
        public SoftwareCache SoftwareCacheUnderLockSecret { get; set; }

        [CborProperty("SoftwareCacheWhenUnlockedSecret")]
        public SoftwareCache SoftwareCacheWhenUnlockedSecret { get; set; }
    }
}
