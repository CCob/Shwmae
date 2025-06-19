using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.Text;
using static BCrypt.PInvoke;
using System.Security.Cryptography;
using Shwmae;
using Shwmae.Ngc;
using Shwmae.VBS;

namespace BCrypt {

    public class SafeBCryptAlgHandle : SafeBCryptHandle {

        public SafeBCryptAlgHandle() {

        }

        public SafeBCryptAlgHandle(bool ownsHandle) : base(ownsHandle) {
        }
        protected override bool ReleaseHandle() {
            BCryptCloseAlgorithmProvider(handle);
            SetHandleAsInvalid();
            return true;
        }
    }

    public class SafeBCryptKeyHandle : SafeBCryptHandle {

        public SafeBCryptKeyHandle() {

        }

        public SafeBCryptKeyHandle(bool ownsHandle) : base(ownsHandle) {
        }

        protected override bool ReleaseHandle() {
            BCryptDestroyKey(handle);
            SetHandleAsInvalid();
            return true;
        }

    }

    public abstract class SafeBCryptHandle : SafeHandleZeroOrMinusOneIsInvalid {

        public SafeBCryptHandle() : this(true) {

        }

        public SafeBCryptHandle(bool ownsHandle) : base(ownsHandle) {
        }

    }

    public static class PInvoke {
        public struct BCRYPT_KEY_LENGTHS_STRUCT {
            public uint dwMinLength;
            public uint dwMaxLength;
            public uint dwIncrement;
        }

        public struct BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
            public uint cbSize;
            public uint dwInfoVersion;
            public IntPtr pbNonce;
            public uint cbNonce;
            public IntPtr pbAuthData;
            public uint cbAuthData;
            public IntPtr pbTag;
            public uint cbTag;
            public IntPtr pbMacContext;
            public uint cbMacContext;
            public uint cbAAD;
            public ulong cbData;
            public uint dwFlags;
        }       

        [DllImport("bcrypt.dll", SetLastError = false, ExactSpelling = true)]
        public static extern uint BCryptSetProperty(SafeBCryptHandle hObject, [MarshalAs(UnmanagedType.LPWStr)] string pszProperty, byte[] pbInput, uint cbInput, uint dwFlags = 0);

        [DllImport("bcrypt.dll", SetLastError = false, ExactSpelling = true)]
        public static extern uint BCryptGetProperty(SafeBCryptHandle hObject, [MarshalAs(UnmanagedType.LPWStr)] string pszProperty, byte[] pbOutput, uint cbOutput, out uint pcbResult, uint dwFlags = 0);

        [DllImport("bcrypt.dll", SetLastError = false, ExactSpelling = true, CharSet = CharSet.Unicode)]
        public static extern uint BCryptOpenAlgorithmProvider(out SafeBCryptAlgHandle phAlgorithm, string pszAlgId, [Optional] string pszImplementation, uint dwFlags = 0);

        [DllImport("bcrypt.dll", SetLastError = false, ExactSpelling = true)]
        public static extern uint BCryptCloseAlgorithmProvider(IntPtr hAlgorithm, uint dwFlags = 0);

        [DllImport("bcrypt.dll", SetLastError = false, ExactSpelling = true)]
        public static extern uint BCryptGenerateSymmetricKey(SafeBCryptAlgHandle hAlgorithm, out SafeBCryptKeyHandle phKey, [Optional] IntPtr pbKeyObject, [Optional] uint cbKeyObject, byte[] pbSecret, uint cbSecret, uint dwFlags = 0);

        [DllImport("bcrypt.dll", SetLastError = false, ExactSpelling = true)]
        public static extern uint BCryptDecrypt(SafeBCryptKeyHandle hKey, byte[] pbInput, uint cbInput, ref BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO pPaddingInfo, byte[] pbIV, uint cbIV, byte[] pbOutput, uint cbOutput, out uint pcbResult, uint dwFlags);

        [DllImport("bcrypt.dll", SetLastError = false, ExactSpelling = true)]
        public static extern uint BCryptEncrypt(SafeBCryptKeyHandle hKey, byte[] pbInput, uint cbInput, ref BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO pPaddingInfo, byte[] pbIV, uint cbIV, byte[] pbOutput, uint cbOutput, out uint pcbResult, uint dwFlags);

        [DllImport("bcrypt.dll", SetLastError = false, ExactSpelling = true)]
        public static extern uint BCryptDestroyKey(IntPtr keyHandle);

        //We borrow the NCryptBufferDesc struct to safe defining the same equivilent BCrypt as they are identical
        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        public static extern unsafe SECURITY_STATUS BCryptKeyDerivation(SafeBCryptKeyHandle hKey, NCryptBufferDesc* pParameterList, byte[] pbDerivedKey, int cbDerivedKey, out int pcbResult, uint dwFlags);
    }

    public static class BCryptInterop {

        public static SafeBCryptKeyHandle ImportIUMKey(byte[] key) {

            var tagLengthsData = new byte[Marshal.SizeOf<BCRYPT_KEY_LENGTHS_STRUCT>()];
            var chainingMode = Encoding.Unicode.GetBytes("ChainingModeGCM\0");
            var status = 0u;

            if (BCryptOpenAlgorithmProvider(out var algo, "AES", null, 0) != 0)
                return null;

            if ((status = BCryptSetProperty(algo, "ChainingMode", chainingMode, (uint)chainingMode.Length)) != 0) {
                throw new CryptographicException($"Failed to set AES GCM chaining mode: 0x{status}");
            }

            if (BCryptGenerateSymmetricKey(algo, out SafeBCryptKeyHandle keyHandle, IntPtr.Zero, 0, key, (uint)key.Length, 0) != 0) {
                return null;
            }

            return keyHandle;
        }

        internal static byte[] DecryptIUMData(byte[] key, byte[] data, byte[] tag, byte[] authData) {
            return GcmDecrypt(data, key, new byte[0xc], tag, authData);
        }

        internal static byte[] EncryptIUMData(SafeBCryptKeyHandle key, byte[] data, out byte[] tag, IUM_AUTH_DATA authData) {

            var paddingInfo = new BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO();
            var nonce = new byte[0xc];
            var result = new byte[data.Length];
            var authDataBytes = authData.ToBytes();
            var status = 0u;
            tag = new byte[0x10];

            unsafe {

                fixed (byte* noncePtr = data, tagPtr = tag, authDataPtr = authDataBytes) {

                    paddingInfo.cbSize = (uint)Marshal.SizeOf<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>();
                    paddingInfo.dwInfoVersion = 1;
                    paddingInfo.cbTag = (uint)tag.Length;
                    paddingInfo.pbTag = (IntPtr)tagPtr;
                    paddingInfo.cbAuthData = (uint)authDataBytes.Length;
                    paddingInfo.pbAuthData = (IntPtr)authDataPtr;
                    paddingInfo.cbNonce = (uint)nonce.Length;
                    paddingInfo.pbNonce = (IntPtr)noncePtr;

                    if ((status = BCryptEncrypt(key, data, (uint)data.Length, ref paddingInfo, nonce, (uint)nonce.Length, result, (uint)result.Length, out var outLen, 0)) != 0) {
                        throw new CryptographicException("Failed to encrypt data");
                    }
                }
            }

            return result;
        }

        public static byte[] DeriveIUMKey(SafeBCryptKeyHandle masterKey, byte[] ctx) {

            SECURITY_STATUS status;
            byte[] derivedKey = new byte[32];

            unsafe {

                var buffers = new NCryptBuffer[] {
                    new NCryptBuffer (BufferType.KDF_LABEL, Encoding.UTF8.GetBytes("IUMDATAPROTECT\0")),
                    new NCryptBuffer (BufferType.KDF_CONTEXT, ctx),
                    new NCryptBuffer (BufferType.KDF_HASH_ALGORITHM, Encoding.Unicode.GetBytes("SHA256\0"))
                };

                fixed (NCryptBuffer* buffAddress = &buffers[0]) {
                    var desc = NCryptBufferDesc.Create();
                    desc.cBuffers = buffers.Length;
                    desc.pBuffers = buffAddress;

                    if ((status = BCryptKeyDerivation(masterKey, &desc, derivedKey, derivedKey.Length, out var written, 0)) != SECURITY_STATUS.ERROR_SUCCESS) {
                        throw new CryptographicException($"Failed to derive wrap key for ctx {ctx.Hex()}: 0x{status:x}");
                    }

                    return derivedKey;
                }
            }
        }

        public static SafeBCryptKeyHandle ImportIUMMasterKey(byte[] key) {

            if (BCryptOpenAlgorithmProvider(out var algo, "SP800_108_CTR_HMAC", null, 0) != 0)
                return null;

            if (BCryptGenerateSymmetricKey(algo, out SafeBCryptKeyHandle keyHandle, IntPtr.Zero, 0, key, (uint)key.Length, 0) != 0) {
                return null;
            }

            return keyHandle;
        }

        public static byte[] GcmDecrypt(byte[] pbData, byte[] pbKey, byte[] pbNonce, byte[] pbTag, byte[] pbAuthData = null) {

            pbAuthData = pbAuthData ?? new byte[0];
            uint status;

            if (BCryptOpenAlgorithmProvider(out var provider, "AES") != 0) {
                throw new CryptographicException("Failed to open AES algorithm provider");
            }
            
            using (provider) {

                var tagLengthsData = new byte[Marshal.SizeOf<BCRYPT_KEY_LENGTHS_STRUCT>()];
                var chainingMode = Encoding.Unicode.GetBytes("ChainingModeGCM\0");

                if ((status = BCryptSetProperty(provider, "ChainingMode", chainingMode, (uint)chainingMode.Length)) != 0){
                    throw new CryptographicException($"Failed to set AES GCM chaining mode: 0x{status}");
                }

                var tagHandle = GCHandle.Alloc(tagLengthsData, GCHandleType.Pinned);

                try {                                        
                    if ((status = BCryptGetProperty(provider, "AuthTagLength", tagLengthsData, (uint)tagLengthsData.Length, out var result)) != 0) {
                        throw new CryptographicException($"Failed to get GCM auth tag length info: 0x{status}");
                    }

                    var tagLengths = tagHandle.AddrOfPinnedObject().ToStructure<BCRYPT_KEY_LENGTHS_STRUCT>();

                    if (pbTag.Length < tagLengths.dwMinLength
                                    || pbTag.Length > tagLengths.dwMaxLength
                                    || (pbTag.Length - tagLengths.dwMinLength) % tagLengths.dwIncrement != 0)
                        throw new ArgumentException("Invalid tag length");

                } finally {
                    tagHandle.Free();
                }
            
                if(BCryptGenerateSymmetricKey(provider, out var keyHandle, IntPtr.Zero, 0, pbKey, (uint)pbKey.Length) != 0) {
                    throw new CryptographicException("Failed to import key");
                }
                
                using (keyHandle) {

                    var authInfo = new BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO();

                    var nonceHandle = GCHandle.Alloc(pbNonce, GCHandleType.Pinned);
                    var tagBufferHandle = GCHandle.Alloc(pbTag, GCHandleType.Pinned);
                    var authDataHandle = GCHandle.Alloc(pbAuthData, GCHandleType.Pinned);
                    
                    authInfo.cbSize = (uint)Marshal.SizeOf(authInfo);
                    authInfo.dwInfoVersion = 1;
                    authInfo.pbNonce = nonceHandle.AddrOfPinnedObject();
                    authInfo.cbNonce = (uint)pbNonce.Length;
                    authInfo.pbTag = tagBufferHandle.AddrOfPinnedObject();
                    authInfo.cbTag = (uint)pbTag.Length;
                    authInfo.pbAuthData = authDataHandle.AddrOfPinnedObject();
                    authInfo.cbAuthData = (uint)pbAuthData.Length;
                  
                    int pcbPlaintext = pbData.Length;             
                    byte[] pbPlaintext = new byte[pcbPlaintext];

                    try {
                        if ((status = BCryptDecrypt(keyHandle, pbData, (uint)pbData.Length, ref authInfo, null, 0, pbPlaintext, (uint)pbPlaintext.Length, out var result, 0)) != 0) {
                            throw new CryptographicException($"Failed to decrypt data: 0x{status:x}");
                        }
                    } finally {
                        nonceHandle.Free();
                        tagBufferHandle.Free();
                        authDataHandle.Free();
                    }

                    return pbPlaintext;
                }                
            }                 
        }
    }
}
