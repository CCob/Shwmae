using DPAPI;
using Shwmae.Ngc.Interface.Protectors;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Shwmae.Ngc.Interface.Keys {
    interface IAzureADKey {

        public string AzureKid { get;  }
        public string Email { get;  }
        public string TenantId { get; }
        public string Idp { get;  }
        public string PartialTGT { get;  }
        public string PRT { get;  }
        public string TransportKeyName { get;  }
        public byte[] EncryptedPopSessionKey { get;  }
        public byte[] DerivedSessionKey { get;  }
        public byte[] Ctx { get;  }
        public string PRTRefreshToken { get;}
        public string AccessToken { get; }
        public string PRTCookie { get; }

        public void GetPRT(RSACng deviceKey, X509Certificate2 deviceCert, bool useKDFv1);
        public void RenewPRT(string sessionKey, string refreshToken, bool useKDFv1, string resource);
    }
}
