using Dahomey.Cbor.Attributes;
using Dahomey.Cbor.Serialization.Conventions;
using Shwmae.Ngc.Interface.Keys;

namespace Shwmae.Ngc.ESS.Keys {


    [CborNamingConvention(typeof(CamelCaseNamingConvention))]
    internal class SoftwareCache {
        public string Alg {  get; set; }
        public int Bits { get; set; }
        public CacheType CacheType { get; set; }
        public int Impl {  get; set; }
        public string Name {  get; set; }
        public SoftwareKeyMaterial Software {  get; set; }  
    }
}
