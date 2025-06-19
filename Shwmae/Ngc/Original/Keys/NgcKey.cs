using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Dahomey.Cbor.Attributes;
using NtCoreLib;
using DPAPI;
using Shwmae.Ngc.Original.Keys.Crypto;
using Shwmae.Ngc.Original.Protectors;
using Shwmae.Ngc.Interface.Keys;
using Shwmae.Ngc.Interface.Protectors;
using Shwmae.TPM;

namespace Shwmae.Ngc.Original.Keys {


    public class NgcKey : INgcKey
    {
        public string Name { get; private set; }
        public string KeyId { get; private set; }
        public string Provider { get; private set; }
        public string KeyPath { get; private set; }
        public NgcContainer User { get; private set; }
        public X509Certificate2 Certificate { get; private set; }
        public bool IsSoftware { get; private set; }
        public bool Dumpable => true;
        public CacheType CacheType => CacheType.Unknown;
        public Algorithm Algorithm { get; private set; }
        public KeyType KeyType { get; private set; }
        public bool? TpmFixedTpm => pcpBlob?.FixedTpm;
        public bool? TpmFixedParent => pcpBlob?.FixedParent;
        public bool? TpmExportable => pcpBlob?.Exportable;

        protected KeyCrypto crypto;

        PCPBlob pcpBlob;

        IMasterKeyProvider masterKeyProvider;

        public NgcKey(NgcContainer user, string path, IMasterKeyProvider masterKeyProvider)
        {

            Name = NgcInterop.ReadNcgFileString(Path.Combine(path, "1.dat"));
            Provider = NgcInterop.ReadNcgFileString(Path.Combine(path, "2.dat"));
            KeyId = NgcInterop.ReadNcgFileString(Path.Combine(path, "3.dat"));
            Algorithm = (Algorithm)Enum.Parse(typeof(Algorithm),NgcInterop.ReadNcgFileString(Path.Combine(path, "12.dat")));
            User = user;
            this.masterKeyProvider = masterKeyProvider;

            if (File.Exists(Path.Combine(path, "4.dat")))
            {
                Certificate = new X509Certificate2(File.ReadAllBytes(Path.Combine(path, "4.dat")));
            }

            if (Provider == "Microsoft Platform Crypto Provider")
            {
                var keyName = SHA1.Create("SHA1").ComputeHash(Encoding.Unicode.GetBytes(KeyId)).Hex() + ".PCPKEY";
                var keys = Directory.EnumerateFiles(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"ServiceProfiles\\LocalService\\AppData\\Local\Microsoft\Crypto\PCPKSP\\"), keyName, SearchOption.AllDirectories);

                if (keys.Count() > 0)
                {
                    KeyPath = keys.First();
                    TryLoadPcpMetadata();
                }

                crypto = new NgcPlatformKeyCrypto(KeyId, masterKeyProvider);
                KeyType = KeyType.TPM;

            }
            else if (Provider == CngProvider.MicrosoftSoftwareKeyStorageProvider.Provider)
            {

                var files = Directory.EnumerateFiles(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"ServiceProfiles\\LocalService\\AppData\\Roaming\Microsoft\Crypto\Keys\"));

                KeyPath = Directory.EnumerateFiles(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"ServiceProfiles\\LocalService\\AppData\\Roaming\Microsoft\Crypto\Keys\"))
                    .Where(kf => CNGKeyBlob.Parse(kf).Name.Equals(KeyId))
                    .FirstOrDefault();

                crypto = new NgcSoftwareKeyCrypto(KeyPath, masterKeyProvider);
                IsSoftware = true;
                KeyType = KeyType.Software;
            }
        }

        void TryLoadPcpMetadata() {
            try {
                var platformKeyFile = new PCPFile(KeyPath);
                var masterKey = masterKeyProvider.GetMasterKey(platformKeyFile.TpmKeysBlob.GuidMasterKey);
                if (masterKey == null)
                    return;

                pcpBlob = new PCPBlob(platformKeyFile.TpmKeysBlob.Decrypt(masterKey.Key));
            } catch (Exception) {
                // Key enumeration should still succeed if PCP metadata cannot be decrypted.
            }
        }

        NgcKey(NgcContainer user, string provider, string id)
        {
            User = user;
            Provider = provider;
            Name = id;
        }

        public static IEnumerable<NgcKey> GetNgcKeys()
        {
            return new CngProvider("Microsoft Passport Key Storage Provider")
                .EnumerateKeys(CngKeyOpenOptions.None)
                .Select(k => new NgcKey(null, "Microsoft Passport Key Storage Provider", k.pszName));
        }

        static INgcKey CreateNgcKey(NgcContainer user, string path, IMasterKeyProvider masterKeyProvider) {
            
            try { 
                var keyId = NgcInterop.ReadNcgFileString(Path.Combine(path, "1.dat"));

                if (keyId.StartsWith("login.windows.net/")) {
                    return new AzureADKey(user, path, masterKeyProvider);
                } else if (File.Exists(Path.Combine(path, "7.dat"))) {
                    return new NgcPassKey(user, path, masterKeyProvider);
                } else {
                    return new NgcKey(user, path, masterKeyProvider);
                }
            }catch(CryptographicException) {
                return default;
            }
        }

        public byte[] Sign(byte[] data, HashAlgorithmName alg)
        {
            //new NgcPin(((NgcProtector)protector).SignPin)
            return crypto.Sign(data, alg);
        }

        public byte[] Decrypt(byte[] data)
        {
            //new NgcPin(((NgcProtector)protector).DecryptPin)
            return crypto.Decrypt(data);
        }

        public byte[] Dump() {

            if (!IsSoftware) {
                throw new InvalidOperationException("Cannot dump TPM backed key");
            } else if (false) {

            } else {
                //TODO: reimplement dumping software key
                return ((NgcSoftwareKeyCrypto)crypto).Export();
            }
        }

        public static IEnumerable<INgcKey> GetNgcKeys(NgcContainer user, IMasterKeyProvider masterKeyProvider)
        {

            List<INgcKey> result = new List<INgcKey>();

            foreach (var ngcUserDir in Directory.EnumerateDirectories(user.Path))
            {
                if (Guid.TryParse(Path.GetFileName(ngcUserDir), out Guid providerId))
                {
                    result.AddRange(Directory.EnumerateDirectories(ngcUserDir)
                        .Where(kd => File.Exists(Path.Combine(kd, "1.dat")))
                        .Select(kd => CreateNgcKey(user, kd, masterKeyProvider))
                        .Where(key => key != null));
                }
            }

            return result;
        }

        public override string ToString()
        {
            return $"{Name} ({Provider})";
        } 
    }
}
