using System;
using NtCoreLib.Ndr.Marshal;
using Shwmae.Ngc.ESS.Protectors;
using Shwmae.Ngc.Interface.Keys;
using Shwmae.VBS;

namespace Shwmae.Ngc.ESS.Authentication {
    internal sealed class ProtectorAuthenticationSession : IDisposable {
        readonly NgcIsoClientTpmSupport client;
        readonly bool removeContainerOnDispose;
        bool disposed;

        public NgcProtectorESS Protector { get; }
        public NdrContextHandle ContainerContext { get; private set; }
        public long CacheTicket { get; }
        public long TransactionTicket { get; }

        internal ProtectorAuthenticationSession(NgcProtectorESS protector,
            NgcIsoClientTpmSupport client, NdrContextHandle containerContext,
            long cacheTicket, long transactionTicket, bool removeContainerOnDispose) {
            Protector = protector;
            this.client = client;
            ContainerContext = containerContext;
            CacheTicket = cacheTicket;
            TransactionTicket = transactionTicket;
            this.removeContainerOnDispose = removeContainerOnDispose;
        }

        public long GetTicket(CacheType cacheType) {
            return cacheType == CacheType.NoCache
                ? TransactionTicket
                : CacheTicket;
        }

        public void Dispose() {
            if (disposed)
                return;
            disposed = true;

            var context = ContainerContext;
            try {
                using (var impersonation = Utils.Impersonate("LocalService")) {
                    if (removeContainerOnDispose) {
                        try {
                            client.s_NgcIsoRemoveContainer(context);
                        } catch {
                        }
                    }

                    try {
                        client.s_NgcIsoCloseContainer(ref context);
                    } catch {
                    }
                }
            } finally {
                ContainerContext = default;
            }
        }
    }
}
