using Shwmae.Ngc.Interface.Keys;
using Shwmae.TPM;
using System;
using System.Security.Cryptography;
using Tpm2Lib;

namespace Shwmae.VBS {

    internal class VBSUtils {

        static byte[] FixedVTL1_Policy = new byte[]{
             0x04, 0x8E, 0x9A, 0x3A, 0xCE, 0x08, 0x58, 0x3F,
             0x79, 0xF3, 0x44, 0xFF, 0x78, 0x5B, 0xBE, 0xA9,
             0xF0, 0x7A, 0xC7, 0xFA, 0x33, 0x25, 0xB3, 0xD4,
             0x9A, 0x21, 0xDD, 0x51, 0x94, 0xC6, 0x58, 0x50
        };

        static ISigSchemeUnion HashAlgoToSigScheme(HashAlgorithmName hashAlgorithm, bool isECCKey) {

            TpmAlgId hashAlgId = hashAlgorithm.Name switch {
                "SHA1" => TpmAlgId.Sha1,
                "SHA256" => TpmAlgId.Sha256,
                "SHA384" => TpmAlgId.Sha384,
                "SHA512" => TpmAlgId.Sha512,
                _ => throw new ArgumentException($"Unsupported hash algorithm: {hashAlgorithm.Name}")
            };

            return isECCKey ? new SigSchemeEcdsa(hashAlgId) : new SigSchemeRsassa(hashAlgId);        
        }

        public static byte[] GetVtl0Blob(PCPBlob pcp, TbsDevice device, bool isECKey) {

            Tpm2 tpm = new Tpm2(device);
            var parentKey = isECKey ? TpmUtils.WindowsECCSRK : TpmUtils.WindowsRSASRK;

            //VTL0 key is typically stored within the normal Platform Crypto Provider KSP inside PCP files
            var vtl0Key = tpm.Load(parentKey, pcp.Private, pcp.Public);

            return new VTL0AuthBlob() {
                KeyName = vtl0Key.Name,
                AuthHandle = vtl0Key.handle,
                TbsHandle = (uint)device.GetHandle(UIntPtr.Zero)
            }.ToBytes();
        }

        public static byte[] SignHash(byte[] hash, HashAlgorithmName algorithm, PCPBlob vtl0_blob, VTL1AuthBlob vtl1Blob, bool isECKey) {

            if (!vtl0_blob.Public.objectAttributes.HasFlag(ObjectAttr.Sign))
                throw new CryptographicException("Key is not authorized for signing");

            Tpm2Device tpmDevice = new TbsDevice(); 
            tpmDevice.Connect();
            Tpm2 tpm = new Tpm2(tpmDevice);
            var parentKey = isECKey ? TpmUtils.WindowsECCSRK : TpmUtils.WindowsRSASRK;

            //Load the VTL1 Policy key which is used to prevent VTL0 space from using the VTL0
            //key without first authorizing via VTL1
            var policyPub = Marshaller.FromTpmRepresentation<TpmPublic>(vtl1Blob.PolicyKeyPublic);
            var policyPriv = Marshaller.FromTpmRepresentation<TpmPrivate>(vtl1Blob.PolicyKeyPrivate);   
            var policyKey = tpm.Load(parentKey, policyPriv, policyPub);

            //VTL0 key is typically stored within the normal Platform Crypto Provider KSP inside PCP files
            var vtl0Key = tpm.Load(parentKey, vtl0_blob.Private, vtl0_blob.Public);

            //Set the policy secret from the decrypted VTL1 blob and start the policy session with it
            policyKey.Auth = vtl1Blob.PolicySecret;
            AuthSession policySession = tpm.StartAuthSessionEx(TpmSe.Policy, TpmAlgId.Sha256);
            
            tpm.PolicySecret(policyKey, policySession, null, null, null, 0, out var ticket);

            //VTL1 then issues a PolicyOR TPM command with a fixed value from NgcIso.exe 
            tpm.PolicyOR(policySession, new Tpm2bDigest[] { new Tpm2bDigest(tpm.PolicyGetDigest(policySession)), new Tpm2bDigest(FixedVTL1_Policy) });

            //Some TPMs seem to reject signature requests without a valid hashcheck provided
            //even though we set the validation hierachy to NULL, which essentially means
            //the digest was generated externally to the TPM
            var hashCheck = new TkHashcheck() {
                tag = TpmSt.Hashcheck,
                hierarchy = TpmHandle.RhNull,
            };

            if (isECKey) {
                return ((SignatureEcdsa)(tpm[policySession].Sign(vtl0Key, hash, HashAlgoToSigScheme(algorithm, true), hashCheck))).signatureR;                    
            } else
                return tpm[policySession].RsaDecrypt(vtl0Key, RsaPkcs1Padding.ApplyPkcs1V15Padding(hash, 256, algorithm), new NullAsymScheme(), hashCheck);
        }

    }
}
