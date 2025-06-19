using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using DPAPI;
using Shwmae.Ngc.ESS;
using Shwmae.Ngc.Interface;
using Shwmae.Vault;
using Shwmae.VBS;

namespace Shwmae.Ngc {
    internal class NgcContainerFactory {

        public static IEnumerable<NgcContainerGeneric> GetAll(string path, BaseOptions baseOptions, IMasterKeyProvider masterKeyProvider, IEnumerable<DecryptedCredential> decryptedCredentials, BaseOptions options, IIumDecrypt decryptor) {
            using (var ctx = Utils.Impersonate("SYSTEM")) {
                return Directory.GetDirectories(path == null ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"ServiceProfiles\LocalService\AppData\Local\Microsoft\Ngc") : path)
                  .Where(container => Guid.TryParse(Path.GetFileName(container), out _))
                  .Select(container => {
                      using (var ctx = Utils.Impersonate("SYSTEM")) {
                          if (File.Exists(Path.Combine(container, "1.dat"))) {
                              return (NgcContainerGeneric)new NgcContainer(container, masterKeyProvider, decryptedCredentials, options);
                          } else {
                              if(baseOptions.NgcIsoClient == null && decryptor == null) {
                                  using (var svcCtx = Utils.Impersonate("LocalService")) {
                                      baseOptions.NgcIsoClient = new NgcIsoClientTpmSupport(abi: baseOptions.NgcIsoAbi);
                                      baseOptions.NgcIsoClient.Connect("\\RPC Control\\NgcTrustletChannel");
                                  }
                              }
                              return (NgcContainerGeneric)new NgcContainerESS(container, decryptor, decryptedCredentials, masterKeyProvider, options);
                          }
                      }
                  });
            }
        }

        public static IEnumerable<NgcContainerGeneric> GetAll(BaseOptions baseOptions, IMasterKeyProvider masterKeyProvider, IEnumerable<DecryptedCredential> decryptedCredentials, BaseOptions options, IIumDecrypt decryptor) {
            return GetAll(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"ServiceProfiles\LocalService\AppData\Local\Microsoft\Ngc"), baseOptions, masterKeyProvider, decryptedCredentials, options, decryptor);    
        }
    }
}
