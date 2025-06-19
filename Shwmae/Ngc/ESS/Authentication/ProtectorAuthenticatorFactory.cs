namespace Shwmae.Ngc.ESS.Authentication {
    internal static class ProtectorAuthenticatorFactory {
        internal static IProtectorAuthenticator Create(BaseOptions options) {
            switch (options.AuthMode) {
                case ESSAuthMode.Official:
                    return new ProtectorAuthenticatorChain(
                        options.ParsedTicket.HasValue
                            ? new CachedTicketAuthenticator(options.ParsedTicket.Value)
                            : null,
                        new RawRecoveryProtectorAuthenticator(options.RecoveryBlob),
                        new PinProtectorAuthenticator(options.PIN),
                        new BioProtectorAuthenticator(),
                        new RecoveryProtectorAuthenticator(options.RecoveryToken));
                case ESSAuthMode.PrintForge:
                    return new ProtectorAuthenticatorChain(
                        options.ParsedTicket.HasValue
                            ? new CachedTicketAuthenticator(options.ParsedTicket.Value)
                            : null,
                        new SecureBioExploitAuthenticator(
                            options is RecoveryAddOptions));
                default:
                    return null;
            }
        }
    }
}
