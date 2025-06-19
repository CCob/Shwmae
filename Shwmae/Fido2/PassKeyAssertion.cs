using Asn1;
using Shwmae.Ngc.Interface.Keys;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace Shwmae.Fido2 {
    internal static class PassKeyAssertion {
        internal static PublicKeyCredential Create(IPassKey key, byte[] challenge,
            string origin, uint signCount) {
            var clientDataJson = Encoding.UTF8.GetBytes(
                $@"{{""type"":""webauthn.get"",""challenge"":""{Utils.Base64Url(challenge)}"",""origin"":""{origin}"",""crossOrigin"":false}}");
            var clientDataHash = SHA256.Create().ComputeHash(clientDataJson);
            var authenticatorData = new AuthenticatorData(key.RpId, signCount).ToByteArray();
            var signature = key.Sign(authenticatorData.Concat(clientDataHash).ToArray(),
                HashAlgorithmName.SHA256);

            if (key.Algorithm != Algorithm.RSA)
                signature = RawEcdsaToDer(signature);

            var credentialId = Utils.Base64Url(key.CredentialId);
            return new PublicKeyCredential(credentialId,
                new AuthenticatorAssertionResponse(
                    Utils.Base64Url(authenticatorData),
                    Utils.Base64Url(clientDataJson),
                    Utils.Base64Url(signature),
                    Utils.Base64Url(key.UserId)));
        }

        static byte[] RawEcdsaToDer(byte[] signature) {
            var r = signature.Take(signature.Length / 2).ToArray();
            var s = signature.Skip(signature.Length / 2).ToArray();
            return AsnElt.Make(AsnElt.SEQUENCE, new[] {
                AsnElt.MakeInteger(r),
                AsnElt.MakeInteger(s)
            }).Encode();
        }
    }
}
