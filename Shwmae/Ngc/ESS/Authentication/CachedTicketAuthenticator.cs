using System;
using NtCoreLib.Ndr.Marshal;
using Shwmae.Ngc.ESS.Protectors;

namespace Shwmae.Ngc.ESS.Authentication {
    internal sealed class CachedTicketAuthenticator : IProtectorAuthenticator {
        readonly long ticket;

        public string Name => "Cached NgcSvc ticket";

        internal CachedTicketAuthenticator(long ticket) {
            if (ticket == 0)
                throw new ArgumentOutOfRangeException(nameof(ticket));
            this.ticket = ticket;
        }

        public bool CanAuthenticate(NgcProtectorESS protector) {
            return protector != null;
        }

        public ProtectorAuthenticationSession Authenticate(NgcProtectorESS protector) {
            if (protector == null)
                return null;

            var client = protector.User.Options.NgcIsoClient;
            if (client == null)
                return null;

            NdrContextHandle containerContext = default;
            var contextOpened = false;
            try {
                using (var impersonation = Utils.Impersonate("LocalService")) {
                    var result = client.s_NgcIsoOpenContainer(protector.User.Id,
                        out containerContext);
                    if (result < 0)
                        throw new InvalidOperationException(
                            $"s_NgcIsoOpenContainer failed with 0x{result:x8}.");
                    contextOpened = true;
                    var session = new ProtectorAuthenticationSession(protector,
                        client, containerContext, ticket, 0, false);
                    contextOpened = false;
                    return session;
                }
            } finally {
                if (contextOpened) {
                    try {
                        using (var impersonation = Utils.Impersonate("LocalService"))
                            client.s_NgcIsoCloseContainer(ref containerContext);
                    } catch {
                    }
                }
            }
        }
    }
}
