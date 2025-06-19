using System.Security.Cryptography;
using DPAPI;

namespace Shwmae.Ngc.Original.Keys.Crypto
{
    public interface KeyCrypto
    {
        byte[] Sign(byte[] data, HashAlgorithmName alg);
        byte[] Decrypt(byte[] data);
    }
}
