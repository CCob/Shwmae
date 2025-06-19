using System;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Dahomey.Cbor;
using Dahomey.Cbor.Attributes;

namespace Shwmae.VBS {
    internal sealed class RecoveryBlobBundle {
        sealed class RecoveryJson {
            [JsonPropertyName("recoveryProtector")]
            public string RecoveryProtector { get; set; }

            [JsonPropertyName("secretStore")]
            public EncryptedStoreJson SecretStore { get; set; }
        }

        sealed class EncryptedStoreJson {
            [JsonPropertyName("version")]
            [CborProperty("version")]
            public int Version { get; set; }

            [JsonPropertyName("type")]
            [CborProperty("type")]
            public int Type { get; set; }

            [JsonPropertyName("encryptedCbor")]
            [CborProperty("encryptedCbor")]
            public string EncryptedCbor { get; set; }
        }

        internal byte[] AuthenticationBlob { get; }
        internal byte[] SecretStoreEnvelope { get; }
        internal bool HasSecretStore => SecretStoreEnvelope != null && SecretStoreEnvelope.Length != 0;

        internal RecoveryBlobBundle(byte[] authenticationBlob, byte[] secretStoreEnvelope) {
            AuthenticationBlob = authenticationBlob ?? throw new ArgumentNullException(nameof(authenticationBlob));
            SecretStoreEnvelope = secretStoreEnvelope ?? throw new ArgumentNullException(nameof(secretStoreEnvelope));
        }

        internal static RecoveryBlobBundle Decode(string encoded) {
            if (string.IsNullOrWhiteSpace(encoded))
                throw new InvalidDataException("The recovery JSON is empty.");

            RecoveryJson recovery;
            try {
                recovery = JsonSerializer.Deserialize<RecoveryJson>(encoded);
            } catch (JsonException exception) {
                throw new InvalidDataException("The recovery value is not valid JSON.", exception);
            }

            if (recovery == null || string.IsNullOrWhiteSpace(recovery.RecoveryProtector) ||
                recovery.SecretStore == null || string.IsNullOrWhiteSpace(recovery.SecretStore.EncryptedCbor)) {
                throw new InvalidDataException(
                    "The recovery JSON must contain recoveryProtector and secretStore.");
            }

            byte[] authenticationBlob;
            byte[] encryptedCbor;
            try {
                authenticationBlob = Convert.FromBase64String(recovery.RecoveryProtector);
                encryptedCbor = Convert.FromBase64String(recovery.SecretStore.EncryptedCbor);
            } catch (FormatException exception) {
                throw new InvalidDataException(
                    "The recoveryProtector or secretStore.encryptedCbor value is not valid base64.", exception);
            }

            if (authenticationBlob.Length == 0 || encryptedCbor.Length == 0)
                throw new InvalidDataException("The recovery JSON contains an empty value.");

            return new RecoveryBlobBundle(authenticationBlob,
                BuildEncryptedStructEnvelope(encryptedCbor,
                    recovery.SecretStore.Version, recovery.SecretStore.Type));
        }

        internal string Encode() {
            EncryptedStoreJson secretStore;
            try {
                secretStore = Cbor.Deserialize<EncryptedStoreJson>(SecretStoreEnvelope);
            } catch (Exception exception) {
                throw new InvalidDataException(
                    "NgcIso returned an invalid recovery secret-store envelope.", exception);
            }

            if (secretStore == null || string.IsNullOrWhiteSpace(secretStore.EncryptedCbor))
                throw new InvalidDataException(
                    "NgcIso returned an incomplete recovery secret-store envelope.");

            return JsonSerializer.Serialize(new RecoveryJson {
                RecoveryProtector = Convert.ToBase64String(AuthenticationBlob),
                SecretStore = secretStore,
            });
        }

        static byte[] BuildEncryptedStructEnvelope(byte[] encryptedCbor, int version, int type) {
            using (var stream = new MemoryStream())
            using (var writer = new BinaryWriter(stream)) {
                writer.Write((byte)0xA3);
                WriteText(writer, "version");
                WriteUnsigned(writer, version);
                WriteText(writer, "type");
                WriteUnsigned(writer, type);
                WriteText(writer, "encryptedCbor");
                WriteText(writer, Convert.ToBase64String(encryptedCbor));
                return stream.ToArray();
            }
        }

        static void WriteUnsigned(BinaryWriter writer, int value) {
            if (value >= 0 && value < 24) {
                writer.Write((byte)value);
            } else if (value >= 0 && value < 0x100) {
                writer.Write((byte)0x18);
                writer.Write((byte)value);
            } else {
                throw new InvalidDataException($"Unsupported recovery secret-store value {value}.");
            }
        }

        static void WriteText(BinaryWriter writer, string value) {
            var bytes = Encoding.UTF8.GetBytes(value);
            if (bytes.Length < 24) {
                writer.Write((byte)(0x60 | bytes.Length));
            } else if (bytes.Length < 0x100) {
                writer.Write((byte)0x78);
                writer.Write((byte)bytes.Length);
            } else if (bytes.Length < 0x10000) {
                writer.Write((byte)0x79);
                writer.Write((byte)(bytes.Length >> 8));
                writer.Write((byte)bytes.Length);
            } else {
                writer.Write((byte)0x7A);
                writer.Write((byte)(bytes.Length >> 24));
                writer.Write((byte)(bytes.Length >> 16));
                writer.Write((byte)(bytes.Length >> 8));
                writer.Write((byte)bytes.Length);
            }
            writer.Write(bytes);
        }
    }
}
