using System;
using System.Collections.Generic;
using System.Dynamic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Policy;
using System.Text;
using System.Text.Json;
using Dahomey.Cbor;
using Dahomey.Cbor.Util;
using Shwmae.Ngc.ESS.Protectors;
using Shwmae.Ngc.Interface.Keys;
using Shwmae.TPM;
using Shwmae.VBS;
using Tpm2Lib;

namespace Shwmae.Ngc.ESS.Keys {
    internal class NgcKeyESS : INgcKey {

        public bool Dumpable => false;
        public string Name  {get; private set;}
        public string KeyId { get; private set; }
        public string Provider => "Microsoft Platform Crypto Provider";
        public string KeyPath { get; protected set; }
        public TpmKeyMaterial ContainerKey { get; private set; }
        public NgcContainerESS User {  get; private set; }
        public CacheType CacheType { get; private set; }
        public Algorithm Algorithm { get; private set; }
        public KeyType KeyType { get; private set; }
        public bool? TpmFixedTpm => pcpBlob?.FixedTpm;
        public bool? TpmFixedParent => pcpBlob?.FixedParent;
        public bool? TpmExportable => pcpBlob?.Exportable;

        byte[] vtl1AuthBlob;

        PCPFile platformKeyFile;

        PCPBlob pcpBlob;

        public NgcKeyESS(NgcContainerESS user, dynamic keyObject, string keyId) {
            Name = keyObject.name.ToString();
            KeyId = keyId;
            KeyPath = "Unknown";
            Algorithm = Enum.Parse(typeof(Algorithm), keyObject.alg.ToString());
            User = user;
            CacheType = (CacheType)((JsonElement)keyObject.cacheType).GetInt32();
            KeyType = (KeyType)((JsonElement)keyObject.impl).GetInt32();

            var encryptedKey = ((JsonElement)keyObject.encrypted).Deserialize<EncryptedKey>();
            var writer = new ByteBufferWriter();
            Cbor.Serialize(encryptedKey, writer);
            vtl1AuthBlob = writer.WrittenSpan.ToArray();

            if (user.Decryption != null) {
                var decData = user.Decryption.Decrypt(Convert.FromBase64String(encryptedKey.encryptedCbor));
                ContainerKey = Cbor.Deserialize<TpmKeyMaterial>(decData);

                // Loading the key index must not require protector authentication.
                // Sign/Decrypt operations authenticate the selected protector first,
                // then unwrap the private authorization material on demand.
                if (!string.IsNullOrEmpty(ContainerKey.KSPKey))
                    LoadContainerKey(ContainerKey.KSPKey, false);

            }
            else if (User.Options.NgcIsoClient != null && KeyType == KeyType.TPM) {

                using (var ctx = Utils.Impersonate("LocalService")){
                    User.Options.NgcIsoClient.s_NgcIsoOpenContainer(User.Id, out var containerCtx);
                    User.Options.NgcIsoClient.s_NgcIsoGetTpmKspKeyName(containerCtx, vtl1AuthBlob.Length, vtl1AuthBlob, out var kspName);
                    User.Options.NgcIsoClient.s_NgcIsoCloseContainer(ref containerCtx);
                    LoadContainerKey(kspName, false);
                }
            }
        }

        void LoadContainerKey(string kspName, bool doDecryption) {

            KeyId = kspName;
            var keyName = SHA1.Create("SHA1").ComputeHash(Encoding.Unicode.GetBytes(KeyId)).Hex() + ".PCPKEY";
            var keyFolder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"ServiceProfiles\\LocalService\\AppData\\Local\Microsoft\Crypto\PCPKSP\\");

            if (Directory.Exists(keyFolder)) {
                var keys = Directory.EnumerateFiles(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"ServiceProfiles\\LocalService\\AppData\\Local\Microsoft\Crypto\PCPKSP\\"), keyName, SearchOption.AllDirectories);
                if (keys.Count() > 0) {
                    KeyPath = keys.First();
                    platformKeyFile = new PCPFile(KeyPath);
                    var mk = User.MasterKeyProvider.GetMasterKey(platformKeyFile.TpmKeysBlob.GuidMasterKey);
                    if (mk == null) {
                        throw new CryptographicException($"Failed to find master key with id {platformKeyFile.TpmKeysBlob.GuidMasterKey}");
                    }
                    pcpBlob = new PCPBlob(platformKeyFile.TpmKeysBlob.Decrypt(mk.Key));
                    if(doDecryption) 
                        DecryptContainerKey();
                }
            } else {
                KeyPath = keyName;
            }
        }

        void DecryptContainerKey() {

            var protector = (NgcProtectorESS)User.GetFirstDecryptedProtector();

            if (protector == null) {
                throw new CryptographicException("No secret stores decrypted due to lack of protector authentication");
            }

            SecretStore secretStore;
            if (protector is BioProtectorESS bioProtector) {
                secretStore = bioProtector.SecureBioSecretStore;
            } else {
                secretStore = protector.SecretStore;
            }

            switch (CacheType) {
                case CacheType.UnderLock:
                    ContainerKey.Decrypt(secretStore.Secrets.SoftwareCacheUnderLockSecret.Software.DecryptedPrivKey);
                    break;
                case CacheType.NoCache:
                    ContainerKey.Decrypt(secretStore.Secrets.SoftwareCacheNoneSecret.Software.DecryptedPrivKey);
                    break;
                case CacheType.Unlocked:
                    ContainerKey.Decrypt(secretStore.Secrets.SoftwareCacheWhenUnlockedSecret.Software.DecryptedPrivKey);
                    break;
            }
        }

        public byte[] Decrypt(byte[] data) {
            throw new NotImplementedException();
        }

        public byte[] Dump() {
            throw new NotSupportedException("Cannot dump ESS keys as they are backed by TPM");
        }

        public byte[] Sign(byte[] data, HashAlgorithmName alg) {

            var essProtector = (NgcProtectorESS)User.GetFirstDecryptedProtector();
            var hasher = HashAlgorithm.Create(alg.Name);
            var hash = hasher.ComputeHash(data);
            var authenticationSession = User.AuthenticationSession;
            var ticket = authenticationSession?.GetTicket(CacheType) ?? 0;

            if (User.Options.Verbose && authenticationSession != null) {
                var ticketType = CacheType == CacheType.NoCache ? "transaction" : "cache";
                Console.WriteLine($"[=] NgcIso signing with {ticketType} ticket for {CacheType} key");
            }

            if (authenticationSession != null && ticket == 0) {
                var ticketType = CacheType == CacheType.NoCache ? "transaction" : "cache";
                throw new CryptographicException($"The authenticator did not produce a {ticketType} ticket for this key");
            }

            if (ticket == 0) {

                if (ContainerKey == null)
                    throw new CryptographicException("Container key metadata is unavailable");

                if (ContainerKey.DecryptedVTL1AuthBlob == null)
                    DecryptContainerKey();

                if (ContainerKey.DecryptedVTL1AuthBlob == null)
                    throw new CryptographicException("Container key has not been decrypted by any authenticated protector");
              
                return VBSUtils.SignHash(hash, alg, pcpBlob, ContainerKey.DecryptedVTL1AuthBlob, Algorithm != Algorithm.RSA);
            
            } else {
                var containerCtx = authenticationSession.ContainerContext;

                var vtl0Blob = VBSUtils.GetVtl0Blob(pcpBlob, User.Options.NgcIsoClient.Device(), Algorithm != Algorithm.RSA);
                var hashType = 0;

                if (Algorithm == Algorithm.RSA) {
                    hash = RsaPkcs1Padding.GetDigestWithPrefix(hash, alg);
                    hashType = 2;
                }

                var result = User.Options.NgcIsoClient.s_NgcIsoSignHash(containerCtx, ticket,
                    (int)KeyType, (int)Algorithm, (int)CacheType,
                    vtl1AuthBlob.Length, vtl1AuthBlob, vtl0Blob.Length, vtl0Blob,
                    null, hash.Length, hash, hashType, 0, null,
                    out _, out _, out var sigLen, out var signature, out var status);

                if (result < 0)
                    throw new CryptographicException($"NgcIso SignHash failed with 0x{result:x8}");
                if (status != 0)
                    throw new CryptographicException($"NgcIso SignHash returned status 0x{status:x8}");

                if (sigLen > 0 && signature != null && sigLen < signature.Length) {
                    var trimmedSignature = new byte[sigLen];
                    Buffer.BlockCopy(signature, 0, trimmedSignature, 0, sigLen);
                    return trimmedSignature;
                }

                return signature;
            }
        }

        protected byte[] GetPublicKeyMaterial() {
            if (pcpBlob?.Public?.unique is EccPoint eccPoint)
                return eccPoint.x.Concat(eccPoint.y).ToArray();

            if (pcpBlob?.Public?.unique is Tpm2bPublicKeyRsa rsaPublic) {
                var parameters = pcpBlob.Public.parameters as RsaParms;
                var exponent = parameters?.exponent ?? 0;
                if (exponent == 0)
                    exponent = 65537;
                var exponentBytes = BitConverter.GetBytes(exponent).Reverse()
                    .SkipWhile(value => value == 0).ToArray();
                return exponentBytes.Concat(rsaPublic.buffer).ToArray();
            }

            return null;
        }

        public static IEnumerable<INgcKey> GetNgcKeys(NgcContainerESS user) {
            using (var ctx = Utils.Impersonate("SYSTEM")) {
                return Directory.EnumerateFiles(Path.Combine(user.Path, "Keys"), "*.json").Select(
                    keyFile => {
                        using (var ctx = Utils.Impersonate("SYSTEM")) {
                            return CreateNgcKey(user, JsonSerializer.Deserialize<ExpandoObject>(File.ReadAllText(keyFile)), Path.GetFileNameWithoutExtension(keyFile));
                        }
                    }
                ).Where(key => key != null);
            }
        }    

        static INgcKey CreateNgcKey(NgcContainerESS user, dynamic keyObject, string keyId) {

            try {
                if (keyObject.name.ToString().StartsWith("login.windows.net/")) {
                    return new AzureADKeyESS(user, keyObject, keyId);
                } else if (keyObject.fidoAccountInfo.ToString() != "") {
                    return new NgcPassKeyESS(user, keyObject, keyId);
                } else {
                    return new NgcKeyESS(user, keyObject, keyId);
                }
            } catch (CryptographicException exception) {
                var keyName = keyObject.name?.ToString();
                var requestedKey = user.Options is KeyOptions keyOptions && keyOptions.KeyName == keyName;
                if (user.Options.Verbose || requestedKey)
                    Console.Error.WriteLine($"[!] Failed to load NGC key {keyName ?? keyId} ({keyId}): {exception.Message}");
                return default;
            }
        }
    }
}
