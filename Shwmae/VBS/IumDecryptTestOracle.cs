using NtCoreLib.Win32.Service;
using System;
using System.ComponentModel;
using System.Threading;

namespace Shwmae.VBS {
    internal sealed class IumDecryptTestOracle : IIumDecrypt, IDisposable {
        readonly NgcIsoClientTpmSupport ngcIsoClient;
        bool disposed;

        public IumDecryptTestOracle(bool verbose, NgcIsoAbi abi) {
            if (abi == null)
                throw new ArgumentNullException(nameof(abi));
            if (!abi.HasFlag(NgcIsoAbiFlags.TestDecryptOracle)) {
                throw new NotSupportedException(
                    $"The installed NgcIso {abi.Version} does not expose the test decrypt oracle. " +
                    "The bundled downgraded trustlet is not used because current Secure Kernel policy blocks it.");
            }

            EnsureNgcServiceRunning();

            using (var context = Utils.Impersonate("LocalService")) {
                ngcIsoClient = new NgcIsoClientTpmSupport(verbose, abi);
                ngcIsoClient.Connect("\\RPC Control\\NgcTrustletChannel");
            }
        }

        public byte[] Decrypt(byte[] data) {
            using (var context = Utils.Impersonate("LocalService")) {
                var status = ngcIsoClient.s_TestNgcIsoDecryptData(
                    data, data.Length, out var result, out var resultLength);
                if (status != 0)
                    throw new Win32Exception(status);

                if (resultLength > 0 && result != null && resultLength < result.Length) {
                    var trimmed = new byte[resultLength];
                    Buffer.BlockCopy(result, 0, trimmed, 0, resultLength);
                    return trimmed;
                }
                return result;
            }
        }

        static void EnsureNgcServiceRunning() {
            using (var scm = ServiceControlManager.Open(ServiceControlManagerAccessRights.Connect))
            using (var service = scm.OpenService("NgcCtnrSvc",
                ServiceAccessRights.QueryStatus | ServiceAccessRights.Start)) {
                if (service.QueryStatus(true).Result.CurrentState == ServiceStatus.Running)
                    return;

                service.Start(null);
                while (service.QueryStatus(true).Result.CurrentState != ServiceStatus.Running)
                    Thread.Sleep(250);
            }
        }

        public void Dispose() {
            if (disposed)
                return;
            disposed = true;
            ngcIsoClient.Dispose();
        }
    }
}
