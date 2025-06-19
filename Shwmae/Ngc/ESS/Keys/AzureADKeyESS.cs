using BCrypt;
using DPAPI;
using Jose;
using JWT;
using JWT.Algorithms;
using JWT.Builder;
using Kerberos.NET.Crypto;
using Kerberos.NET.Entities;
using Microsoft.Win32;
using Newtonsoft.Json;
using OktaTerrify.Signers;
using Shwmae.Ngc.Interface.Keys;
using Shwmae.Ngc.Interface.Protectors;
using Shwmae.Ngc.Original.Keys;
using Shwmae.Ngc.Original.Keys.Crypto;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Policy;
using System.Text;
using Tpm2Lib;

namespace Shwmae.Ngc.ESS.Keys {
    internal class AzureADKeyESS : NgcKeyESS, IAzureADKey, KeyCrypto {
        public AzureADKeyESS(NgcContainerESS user, dynamic value, string keyId) : base(user, (object)value, keyId) {

            var identity = Utils.ParseEntraKey(Name);
            Idp = identity.Idp;
            TenantId = identity.TenantId;
            Email = identity.Email;
            var cert = new X509Certificate2(Convert.FromBase64String(value.cert.ToString()));
            RSACryptoServiceProvider rsa = (RSACryptoServiceProvider)cert.PublicKey.Key;
            var cng = CngKey.Import(rsa.ExportCspBlob(false), CngKeyBlobFormat.GenericPublicBlob);
            AzureKid = Convert.ToBase64String(new SHA256Managed().ComputeHash(cng.Export(CngKeyBlobFormat.GenericPublicBlob)));
        }

        public string AzureKid { get; private set; }

        public string Email { get; private set; }

        public string TenantId { get; private set; }

        public string Idp { get; private set; }

        public string PartialTGT { get; private set; }

        public string PRT { get; private set; }

        public string TransportKeyName { get; private set; }

        public byte[] EncryptedPopSessionKey { get; private set; }

        public byte[] DerivedSessionKey { get; private set; }

        public byte[] Ctx { get; private set; }

        public string PRTRefreshToken { get; private set; }

        public string AccessToken { get; private set; }

        public string PRTCookie { get; private set; }

        string GeneratatePRTRequestJWT(INgcProtector protector, RSACng deviceKey, X509Certificate2 deviceCert,  string requestNonce) {

            var dateTimeProvider = new UtcDateTimeProvider();
            var algorithm = new CngRSAAlgorithm(deviceKey);

            return JwtBuilder.Create()
                .AddHeader("kid", AzureKid)
                .AddHeader("typ", "JWT")
                .AddHeader("x5c", Convert.ToBase64String(deviceCert.Export(X509ContentType.Cert)))

                .AddClaim("request_nonce", requestNonce)
                .AddClaim("scope", "openid aza ugs")
                .AddClaim("win_ver", "10.0.22621.2792")
                .AddClaim("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
                .AddClaim("username", Email)
                .AddClaim("assertion", GenerateAssertionJWT(protector, requestNonce))
                .AddClaim("group_sids", new string[] { })
                .AddClaim("client_id", "38aa3b87-a06d-4817-b275-7a316988d93b")

                .WithAlgorithm(algorithm)
                .WithDateTimeProvider(dateTimeProvider)
                .WithSecret(new byte[0])
                .Encode();
        }

        string GenerateAssertionJWT(INgcProtector protector, string requestNonce) {

            var dateTimeProvider = new UtcDateTimeProvider();
            var issueTime = DateTime.UtcNow;
            var algorithm = new JwtSignerRS256(this, User.MasterKeyProvider);

            return JwtBuilder.Create()
                .AddHeader("kid", AzureKid)
                .AddHeader("typ", "JWT")
                .AddHeader("use", "ngc")

                .Audience(TenantId.ToUpper())
                .Issuer(Email)
                .IssuedAt(issueTime)
                .ExpirationTime(issueTime.AddMinutes(5))
                .AddClaim("request_nonce", requestNonce)
                .AddClaim("scope", "openid aza ugs")

                .WithAlgorithm(algorithm)
                .WithDateTimeProvider(dateTimeProvider)
                .WithSecret(new byte[0])
                .Encode();
        }

        public string GeneratePRTRenewalJWT(string nonce, string prtRefreshToken, bool kdfv1, byte[] secret, string resource) {

            var builder = JwtBuilder.Create()
                .AddHeader("ctx", Convert.ToBase64String(Ctx))
                .AddHeader("kdf_ver", kdfv1 ? 1 : 2)

                .AddClaim("request_nonce", nonce)
                .AddClaim("scope", "openid aza ugs")
                .AddClaim("win_ver", "10.0.22621.2792")
                .AddClaim("grant_type", "refresh_token")
                .AddClaim("iss", "aad:brokerplugin")
                .AddClaim("group_sids", new string[] { })
                .AddClaim("client_id", "38aa3b87-a06d-4817-b275-7a316988d93b")
                .AddClaim("refresh_token", prtRefreshToken)
                .AddClaim("previous_refresh_token", prtRefreshToken)
                ;

            if(resource != null) 
                builder.AddClaim("resource", resource);

            if (secret == null) {
                return builder.WithAlgorithm(new NoneAlgorithm())
                        .Encode();
            } else {
                return builder.WithAlgorithm(new HMACSHA256Algorithm())
                        .WithSecret(secret)
                        .Encode();
            }
        }

        public string CreatePRTCookie(string nonce, string prt, byte[] ctx, byte[] secret = null) {

            var builder = JwtBuilder.Create()
                          .AddHeader("ctx", Convert.ToBase64String(ctx))
                          .AddHeader("kdf_ver", 2)

                          .AddClaim("request_nonce", nonce)
                          .AddClaim("is_primary", "true")
                          .AddClaim("refresh_token", prt);


            if (secret == null) {
                return builder.WithAlgorithm(new NoneAlgorithm())
                        .Encode();
            } else {
                return builder.WithAlgorithm(new HMACSHA256Algorithm())
                        .WithSecret(secret)
                        .Encode();
            }
        }

        //Generates a PRT Cookie using KDFv2. Pointless supporting KDFv1 now, since it's been disabled
        public string GeneratePRTCookie(string pRTRefreshToken) {

            var nonce = GetChallenge();
            var ctx = new byte[24];
            FillRandom(ctx);

            using (var impCtx = Utils.Impersonate("SYSTEM")) {
                var jwt = CreatePRTCookie(nonce, PRTRefreshToken, ctx);
                var secret = GetDerivedKeyFromSessionKey(ctx, Utils.Base64Url(jwt.Split('.')[1]), EncryptedPopSessionKey);
                return CreatePRTCookie(nonce, PRTRefreshToken, ctx, secret);
            }
        }

        string GetChallenge() {

            var tokenURL = $"https://login.microsoftonline.com/{TenantId}/oauth2/token";
            var httpClient = new HttpClient();
            var response = ReadResponse(httpClient.PostAsync(tokenURL,
                new FormUrlEncodedContent(new KeyValuePair<string, string>[] { new KeyValuePair<string, string>("grant_type", "srv_challenge") }))
                .Result, "request PRT challenge");

            var obj = JsonConvert.DeserializeObject<dynamic>(response);
            var nonce = (string)obj?.Nonce;
            if (string.IsNullOrWhiteSpace(nonce))
                throw new InvalidOperationException($"Entra challenge response did not contain a nonce: {DescribeResponse(response)}");
            return nonce;
        }

        public void RenewPRT(string sessionKey, string refreshToken, bool kdfv1, string resource) {

            Ctx = new byte[24];
            PRTRefreshToken = refreshToken;
            try {
                EncryptedPopSessionKey = Utils.Base64Url(sessionKey.Trim());
            } catch (FormatException exception) {
                throw new ArgumentException("The PRT session key is not valid Base64URL", nameof(sessionKey), exception);
            }
            if (EncryptedPopSessionKey.Length == 0)
                throw new ArgumentException("The PRT session key is empty", nameof(sessionKey));

            var tokenURL = $"https://login.microsoftonline.com/{TenantId}/oauth2/token";
            var httpClient = new HttpClient();
            var nonce = GetChallenge();
            FillRandom(Ctx);

            using (var impersonteCtx = Utils.Impersonate("SYSTEM")) {
                if (!kdfv1) {
                    var tmpJWT = GeneratePRTRenewalJWT(nonce, PRTRefreshToken, kdfv1, null, resource);
                    DerivedSessionKey = GetDerivedKeyFromSessionKey(Ctx, Utils.Base64Url(tmpJWT.Split('.')[1]), EncryptedPopSessionKey);
                } else {
                    DerivedSessionKey = GetDerivedKeyFromSessionKey(Ctx, EncryptedPopSessionKey);
                }
            }

            var jwtToken = GeneratePRTRenewalJWT(nonce, PRTRefreshToken, kdfv1, DerivedSessionKey, resource);

            var formValues = new Dictionary<string, string>() {
                { "request", jwtToken},
                { "windows_api_version", "2.2" },
                { "grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer" },
                { "client_info", "1" },
                { "tgt", "true" },
                { "client_id", "" },
                { "amr_values", "ngcmfa" }
            };
        
            var response = ReadResponse(httpClient.PostAsync(tokenURL,
                new FormUrlEncodedContent(formValues)).Result, "renew PRT");

            if (response.Split('.').Length != 5)
                throw new InvalidOperationException($"Entra PRT renewal returned a non-JWE response: {DescribeResponse(response)}");

            var key = Jose.JWT.Headers(response);
            var token = JweToken.FromString(response);

            if (!key.TryGetValue("ctx", out var responseContext) || responseContext == null)
                throw new InvalidOperationException("Entra PRT renewal JWE did not contain a ctx header");

            using (var impersonteCtx = Utils.Impersonate("SYSTEM")) {
                DerivedSessionKey = GetDerivedKeyFromSessionKey(
                    Utils.Base64Url((string)responseContext), EncryptedPopSessionKey);
            }

            byte[] decryptedData;

            if (token.Iv.Length == 12) {
                decryptedData = BCryptInterop.GcmDecrypt(token.Ciphertext, DerivedSessionKey, token.Iv, token.AuthTag);
            } else {
                decryptedData = Utils.AesDecrypt(token.Ciphertext, DerivedSessionKey, token.Iv);
            }
        
            ParsePRT(Encoding.UTF8.GetString(decryptedData), true);

            PRTCookie = GeneratePRTCookie(PRTRefreshToken);
        }

        static void FillRandom(byte[] buffer) {
            using (var rng = RandomNumberGenerator.Create())
                rng.GetBytes(buffer);
        }

        static string ReadResponse(HttpResponseMessage response, string operation) {
            var content = response.Content.ReadAsStringAsync().Result;
            if (!response.IsSuccessStatusCode)
                throw new InvalidOperationException($"Failed to {operation}: HTTP {(int)response.StatusCode} {response.ReasonPhrase}: {DescribeResponse(content)}");
            return content;
        }

        static string DescribeResponse(string response) {
            if (string.IsNullOrWhiteSpace(response))
                return "empty response";
            try {
                dynamic error = JsonConvert.DeserializeObject<dynamic>(response);
                var code = (string)error?.error;
                var description = (string)error?.error_description;
                if (!string.IsNullOrWhiteSpace(code) || !string.IsNullOrWhiteSpace(description))
                    return $"{code}: {description}".Trim(' ', ':');
            } catch {
            }
            return response.Length <= 1024 ? response : response.Substring(0, 1024) + "...";
        }

        public void GetPRT(RSACng deviceKey, X509Certificate2 deviceCert, bool useKDFv1) {

            var protector = User.GetFirstDecryptedProtector();

            if (protector == null) {
                throw new CryptographicException("No protectors have been authenticated, cannot obtain PRT");
            }

            var tokenURL = $"https://login.microsoftonline.com/{TenantId}/oauth2/token";
            var httpClient = new HttpClient();
            var response = httpClient.PostAsync(tokenURL,
                new FormUrlEncodedContent(new KeyValuePair<string, string>[] { new KeyValuePair<string, string>("grant_type", "srv_challenge") }))
                .Result.Content.ReadAsStringAsync().Result;

            var obj = JsonConvert.DeserializeObject<dynamic>(response);
            //dynamic prt;

            using (var ctx = Utils.Impersonate("Ngc")) {

                var prtRequestJwt = GeneratatePRTRequestJWT(protector, deviceKey, deviceCert, (string)obj.Nonce);

                response = httpClient.PostAsync(tokenURL,
                    new FormUrlEncodedContent(new KeyValuePair<string, string>[] {
                    new KeyValuePair<string, string>("request", prtRequestJwt),
                    new KeyValuePair<string, string>("windows_api_version", "2.2"),
                    new KeyValuePair<string, string>("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                    new KeyValuePair<string, string>("tgt", "true"),
                    }))
                    .Result.Content.ReadAsStringAsync().Result;
            }

            ParsePRT(response, false);

            RenewPRT(Utils.Base64Url(EncryptedPopSessionKey), PRTRefreshToken, false, "urn:ms-drs:enterpriseregistration.windows.net");
        }

        CngKey GetTransportKey() {

            var idpHash = new SHA256Managed().ComputeHash(Encoding.Unicode.GetBytes(Idp)).Hex();
            var tenantHash = new SHA256Managed().ComputeHash(Encoding.Unicode.GetBytes(TenantId)).Hex();
            var emailHash = new SHA256Managed().ComputeHash(Encoding.Unicode.GetBytes(Email)).Hex();
            var deviceTransportKey = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Control\Cryptography\Ngc\KeyTransportKey\PerDeviceKeyTransportKey\{idpHash}\{tenantHash}", false);
            string keyName;

            if (Provider == CngProvider.MicrosoftSoftwareKeyStorageProvider.Provider) {
                keyName = (string)deviceTransportKey.GetValue("SoftwareKeyTransportKeyName");
            } else {
                keyName = (string)deviceTransportKey.GetValue("TpmKeyTransportKeyName");
            }

            TransportKeyName = keyName;

            return CngKey.Open(keyName, new CngProvider(Provider));
        }

        byte[] GetDerivedKeyFromSessionKey(byte[] ctx, byte[] jwt, byte[] encryptedKey) {
            var sha256 = SHA256.Create();
            var ctxv2 = sha256.ComputeHash(ctx.Concat(jwt).ToArray());
            return GetDerivedKeyFromSessionKey(ctxv2, encryptedKey);
        }

        byte[] GetDerivedKeyFromSessionKey(byte[] ctx, byte[] encryptedKey) {

            SECURITY_STATUS status;

            using (var transportKey = GetTransportKey()) {

                if ((status = NgcInterop.NCryptImportKey(transportKey.ProviderHandle, transportKey.Handle, "OpaqueTransport", IntPtr.Zero, out var derivationKey, encryptedKey, (uint)encryptedKey.Length, 0)) != SECURITY_STATUS.ERROR_SUCCESS) {
                    throw new CryptographicException($"Failed to import transport key: 0x{status:x}");
                }

                byte[] derivedKey = new byte[32];

                unsafe {

                    var buffers = new NCryptBuffer[] {
                        new NCryptBuffer (BufferType.KDF_LABEL, Encoding.UTF8.GetBytes("AzureAD-SecureConversation")),
                        new NCryptBuffer (BufferType.KDF_CONTEXT, ctx),
                        new NCryptBuffer (BufferType.KDF_HASH_ALGORITHM, Encoding.Unicode.GetBytes("SHA256\0"))
                    };

                    fixed (NCryptBuffer* buffAddress = &buffers[0]) {
                        var desc = NCryptBufferDesc.Create();
                        desc.cBuffers = buffers.Length;
                        desc.pBuffers = buffAddress;

                        if ((status = NgcInterop.NCryptKeyDerivation(derivationKey, &desc, derivedKey, derivedKey.Length, out var written, 0)) != SECURITY_STATUS.ERROR_SUCCESS) {
                            throw new CryptographicException($"Failed to derive session key for ctx {ctx.Hex()}: 0x{status:x}");
                        }

                        return derivedKey;
                    }
                }
            }
        }

        byte[] DecryptSessionKey(byte[] encryptedKey) {

            SECURITY_STATUS status;

            using (var transportKey = GetTransportKey()) {

                if ((status = NgcInterop.NCryptImportKey(transportKey.ProviderHandle, transportKey.Handle, "OpaqueTransport", IntPtr.Zero, out var derivationKey, encryptedKey, (uint)encryptedKey.Length, 0)) != SECURITY_STATUS.ERROR_SUCCESS) {
                    throw new CryptographicException($"Failed to import session key: 0x{status:x}");
                }

                if ((status = NgcInterop.NCryptExportKey(derivationKey, IntPtr.Zero, "OpaqueTransport", IntPtr.Zero, null, 0, out var size, 0x800)) != SECURITY_STATUS.ERROR_SUCCESS) {
                    throw new CryptographicException($"Failed to get session key size: 0x{status:x}");
                }

                var sessionKeyBlob = new byte[size];

                if ((status = NgcInterop.NCryptExportKey(derivationKey, IntPtr.Zero, "OpaqueTransport", IntPtr.Zero, sessionKeyBlob, (uint)sessionKeyBlob.Length, out size, 0x800)) != SECURITY_STATUS.ERROR_SUCCESS) {
                    throw new CryptographicException($"Failed to get session key size: 0x{status:x}");
                }

                return sessionKeyBlob;
            }
        }

        void ParsePRT(string response, bool renewal) {

            PRT = response;
            var prt = JsonConvert.DeserializeObject<dynamic>(response);
            PRTRefreshToken = prt["refresh_token"];
            var sessionKey = (string)prt.session_key_jwe;

            if (!renewal) {
                EncryptedPopSessionKey = Utils.Base64Url(sessionKey.Split(new char[] { '.' })[1]);
            } else if(prt.ContainsKey("access_token")) {
                AccessToken = prt["access_token"];
            }

            var tgt_ad = JsonConvert.DeserializeObject<dynamic>((string)prt.tgt_ad);

            if (tgt_ad != null && tgt_ad.clientKey != null) {

                using (var impersonteCtx = Utils.Impersonate("SYSTEM")) {

                    Ctx = new byte[24];
                    new Random().NextBytes(Ctx);
                    DerivedSessionKey = GetDerivedKeyFromSessionKey(Ctx, EncryptedPopSessionKey);
                    byte[] tgtSessionKey;

                    if (!renewal) {
                        var tgt_key = Jose.JWT.Headers((string)tgt_ad.clientKey);
                        var tgt_token = JweToken.FromString((string)tgt_ad.clientKey);
                        var tgtpopSessionKey = GetDerivedKeyFromSessionKey(Convert.FromBase64String((string)tgt_key["ctx"]), EncryptedPopSessionKey);
                        var decryptedTPMSessionKey = DecryptSessionKey(EncryptedPopSessionKey);
                        tgtSessionKey = Utils.AesDecrypt(tgt_token.Ciphertext, tgtpopSessionKey, tgt_token.Iv);
                    } else {
                        tgtSessionKey = Convert.FromBase64String((string)tgt_ad.clientKey);
                    }

                    var tgtCrypto = CryptoService.CreateTransform(EncryptionType.AES256_CTS_HMAC_SHA1_96);
                    var asRep = KrbAsRep.DecodeApplication(Convert.FromBase64String((string)tgt_ad.messageBuffer));
                    var krbCred = tgtCrypto.Decrypt(asRep.EncPart.Cipher, new KerberosKey(tgtSessionKey), KeyUsage.EncAsRepPart);
                    var krbCredObj = KrbEncAsRepPart.DecodeApplication(krbCred);

                    var krbCredInfo = new KrbCredInfo();
                    krbCredInfo.Key = new KrbEncryptionKey() { EType = EncryptionType.AES256_CTS_HMAC_SHA1_96, KeyValue = krbCredObj.Key.KeyValue, Usage = KeyUsage.EncAsRepPart };
                    krbCredInfo.Realm = krbCredObj.Realm;
                    krbCredInfo.AuthTime = krbCredObj.AuthTime;
                    krbCredInfo.StartTime = krbCredObj.StartTime;
                    krbCredInfo.EndTime = krbCredObj.EndTime;
                    krbCredInfo.SName = krbCredObj.SName;
                    krbCredInfo.RenewTill = krbCredObj.RenewTill;
                    krbCredInfo.PName = asRep.CName;
                    krbCredInfo.Flags = krbCredObj.Flags;
                    krbCredInfo.SRealm = krbCredObj.Realm;

                    PartialTGT = Convert.ToBase64String(KrbCred.WrapTicket(asRep.Ticket, krbCredInfo).EncodeApplication().ToArray());
                }
            } else {
                // We still want to have a Ctx + derived key combination as long as KDFv1 works
                using (var impersonteCtx = Utils.Impersonate("SYSTEM")) {
                    Ctx = new byte[24];
                    new Random().NextBytes(Ctx);
                    DerivedSessionKey = GetDerivedKeyFromSessionKey(Ctx, EncryptedPopSessionKey);
                }
            }
        }
    }
}
