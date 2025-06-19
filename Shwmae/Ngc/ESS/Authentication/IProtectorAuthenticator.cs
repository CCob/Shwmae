using Shwmae.Ngc.ESS.Protectors;

namespace Shwmae.Ngc.ESS.Authentication {
    internal interface IProtectorAuthenticator {
        string Name { get; }

        bool CanAuthenticate(NgcProtectorESS protector);

        ProtectorAuthenticationSession Authenticate(NgcProtectorESS protector);
    }
}
