using System.Collections.Generic;
using System.Linq;
using Shwmae.Ngc.ESS.Protectors;

namespace Shwmae.Ngc.ESS.Authentication {
    internal sealed class ProtectorAuthenticatorChain : IProtectorAuthenticator {
        readonly IReadOnlyList<IProtectorAuthenticator> authenticators;

        public string Name => string.Join(", ", authenticators.Select(authenticator => authenticator.Name));

        internal ProtectorAuthenticatorChain(params IProtectorAuthenticator[] authenticators) {
            this.authenticators = authenticators
                .Where(authenticator => authenticator != null)
                .ToArray();
        }

        public bool CanAuthenticate(NgcProtectorESS protector) {
            return authenticators.Any(authenticator => authenticator.CanAuthenticate(protector));
        }

        public ProtectorAuthenticationSession Authenticate(NgcProtectorESS protector) {
            foreach (var authenticator in authenticators) {
                if (!authenticator.CanAuthenticate(protector))
                    continue;

                var session = authenticator.Authenticate(protector);
                if (session != null)
                    return session;
            }
            return null;
        }
    }
}
