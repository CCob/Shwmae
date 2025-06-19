using System;
using NtCoreLib.Ndr.Marshal;
using Shwmae.Ngc.ESS.Protectors;
using Shwmae.Ngc.Interface.Protectors;

namespace Shwmae.Ngc.ESS.Authentication {
    internal abstract class NgcIsoProtectorAuthenticator<TProtector> : IProtectorAuthenticator
        where TProtector : NgcProtectorESS {

        public abstract string Name { get; }

        protected abstract ProtectorType RpcProtectorType { get; }

        public bool CanAuthenticate(NgcProtectorESS protector) {
            return protector is TProtector typedProtector && CanAuthenticate(typedProtector);
        }

        protected virtual bool CanAuthenticate(TProtector protector) {
            return true;
        }

        protected abstract byte[] GetAuthenticationData(TProtector protector);

        public ProtectorAuthenticationSession Authenticate(NgcProtectorESS protector) {
            var typedProtector = protector as TProtector;
            if (typedProtector == null || !CanAuthenticate(typedProtector))
                return null;

            var authenticationData = GetAuthenticationData(typedProtector);
            if (authenticationData == null || authenticationData.Length == 0)
                return null;

            var client = protector.User.Options.NgcIsoClient;
            if (client == null)
                return null;

            NdrContextHandle containerContext = default;
            var contextOpened = false;
            try {
                using (var impersonation = Utils.Impersonate("LocalService")) {
                    Check(client.s_NgcIsoOpenContainer(protector.User.Id, out containerContext),
                        nameof(client.s_NgcIsoOpenContainer));
                    contextOpened = true;

                    long? transactionTicket = 0;
                    Check(client.s_NgcIsoAuthenticateProtector(containerContext,
                        new NdrEnum16((short)RpcProtectorType), authenticationData.Length,
                        authenticationData, out var status, out var cacheTicket,
                        ref transactionTicket), nameof(client.s_NgcIsoAuthenticateProtector));

                    if (status != 0)
                        return null;
                    if (cacheTicket == 0 && (transactionTicket ?? 0) == 0)
                        return null;

                    if (protector.User.Options.Verbose) {
                        Console.WriteLine($"[=] {Name} authentication returned " +
                            $"cache ticket: {(cacheTicket != 0 ? "yes" : "no")}, " +
                            $"transaction ticket: {((transactionTicket ?? 0) != 0 ? "yes" : "no")}");
                    }

                    contextOpened = false;
                    return new ProtectorAuthenticationSession(protector, client, containerContext,
                        cacheTicket, transactionTicket ?? 0, false);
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

        static void Check(int result, string operation) {
            if (result < 0)
                throw new InvalidOperationException($"{operation} failed with 0x{result:x8}.");
        }
    }
}
