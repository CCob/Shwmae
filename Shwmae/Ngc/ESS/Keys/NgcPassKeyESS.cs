using Shwmae.Ngc.ESS.Protectors;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography;
using System;
using Shwmae.Ngc.Interface.Keys;
using Dahomey.Cbor.ObjectModel;
using Dahomey.Cbor;
using Newtonsoft.Json.Linq;
using Shwmae.Fido2;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;

namespace Shwmae.Ngc.ESS.Keys {
    internal class NgcPassKeyESS : NgcKeyESS , IPassKey {

        public string RpId { get; private set; }
        public string UserName { get; private set; }
        public string DisplayName { get; private set; }
        public byte[] UserId { get; private set; }
        public byte[] PublicKey { get; private set; } = new byte[0];
        public byte[] CredentialId { get; private set; } = new byte[0];
        public byte[] Icon { get; private set; } = new byte[0];
        public uint SignCount { get; private set; }

        string FidoAccountInfo;
        readonly string keyJsonPath;
        static readonly ConcurrentDictionary<string, object> counterLocks =
            new ConcurrentDictionary<string, object>(StringComparer.OrdinalIgnoreCase);

        public NgcPassKeyESS(NgcContainerESS user, dynamic fidoKey, string keyId) : base(user, (object)fidoKey, keyId) {
            keyJsonPath = Path.Combine(user.Path, "Keys", keyId + ".json");
            FidoAccountInfo = fidoKey.fidoAccountInfo.ToString();
            SignCount = ReadSignCount(fidoKey);

            var passkeyObj = Cbor.Deserialize<CborObject>(Convert.FromBase64String(FidoAccountInfo));

            if (passkeyObj.TryGetValue(CborValueConvert.ToValue(2), out var rpInfo)) {
                RpId = Utils.StripQuotes(((CborObject)rpInfo)[CborValueConvert.ToValue("id")].ToString());
            }

            if (passkeyObj.TryGetValue(CborValueConvert.ToValue(3), out var userInfo)) {
                var userId = ((CborObject)userInfo)[CborValueConvert.ToValue("id")].ToString();

                if (userId[0] == 'h') {
                    UserId = userId.Substring(2, userId.Length - 2).FromHex();
                } else {
                    throw new NotImplementedException("Only hex encoded string type currently supported");
                }

                UserName = Utils.StripQuotes(((CborObject)userInfo)[CborValueConvert.ToValue("name")].ToString());
                DisplayName = Utils.StripQuotes(((CborObject)userInfo)[CborValueConvert.ToValue("displayName")].ToString());
            }

            byte[] rawKey = null;
            try {
                using (var key = CngKey.Open(KeyId, new CngProvider("Microsoft Platform Crypto Provider"))) {
                    if (key.AlgorithmGroup == CngAlgorithmGroup.Rsa) {
                        PublicKey = key.Export(CngKeyBlobFormat.GenericPublicBlob);
                        //skip BCRYPT_RSAKEY_BLOB header size
                        rawKey = PublicKey.Skip(0x18).ToArray();
                    } else if (key.AlgorithmGroup == CngAlgorithmGroup.ECDsa) {
                        //skip BCRYPT_ECCKEY_BLOB header size
                        PublicKey = key.Export(CngKeyBlobFormat.EccPublicBlob);
                        rawKey = PublicKey.Skip(8).ToArray();
                    }
                }
            } catch (CryptographicException){
            }

            rawKey = rawKey ?? GetPublicKeyMaterial();
            if (rawKey != null)
                CredentialId = SHA256.Create().ComputeHash(rawKey);
        }

        public PublicKeyCredential SignAssertion(byte[] challenge, string origin) {
            var counterLock = counterLocks.GetOrAdd(keyJsonPath, _ => new object());
            lock (counterLock) {
                var keyObject = JObject.Parse(File.ReadAllText(keyJsonPath, Encoding.UTF8));
                var storedSignCount = keyObject["fidoSignCount"]?.Value<uint>() ?? SignCount;
                var nextSignCount = checked(storedSignCount + 1);
                var assertion = PassKeyAssertion.Create(this, challenge, origin, nextSignCount);

                keyObject["fidoSignCount"] = nextSignCount;
                File.WriteAllText(keyJsonPath, keyObject.ToString(Newtonsoft.Json.Formatting.Indented),
                    new UTF8Encoding(false));
                SignCount = nextSignCount;
                return assertion;
            }
        }

        static uint ReadSignCount(dynamic fidoKey) {
            if (!(fidoKey is IDictionary<string, object> properties) ||
                !properties.TryGetValue("fidoSignCount", out var value) || value == null)
                return 0;

            if (value is JsonElement element) {
                if (element.ValueKind == JsonValueKind.Number && element.TryGetUInt32(out var count))
                    return count;
                if (element.ValueKind == JsonValueKind.String &&
                    uint.TryParse(element.GetString(), out count))
                    return count;
            }

            return Convert.ToUInt32(value);
        }
    }
}
