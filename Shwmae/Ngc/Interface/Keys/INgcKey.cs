using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using DPAPI;
using SharpDPAPI;
using Shwmae.Ngc.Interface.Protectors;

namespace Shwmae.Ngc.Interface.Keys {

    public enum CacheType {
        Unknown = 0,
        NoCache = 1,
        Unlocked = 2,
        UnderLock = 4,
    }

    public enum Algorithm {
        RSA = 1,
        ECDSA_P256 = 4,
        ECDSA_P384 = 5,
        ECDSA_P521 = 6,
        ECDH_P256 = 7,
        ECDH_P384 = 8,
        ECDH_P521 = 9
    }
    public enum KeyType {
        Software = 1,
        TPM = 2,
    }

    public interface INgcKey {

        public bool Dumpable { get; }

        public string Name { get; }
        public string KeyId { get; }

        public string Provider { get; }

        public string KeyPath { get; }

        public CacheType CacheType { get; }

        public KeyType KeyType { get; }

        public Algorithm Algorithm { get; }

        public bool? TpmFixedTpm { get; }

        public bool? TpmFixedParent { get; }

        public bool? TpmExportable { get; }

        public byte[] Sign(byte[] data, HashAlgorithmName alg);

        public byte[] Decrypt(byte[] data);

        public byte[] Dump();
    }
}
