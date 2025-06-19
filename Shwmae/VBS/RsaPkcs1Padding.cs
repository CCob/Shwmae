
using System;
using System.Diagnostics;
using System.Linq;
using System.Security.Cryptography;

public static class RsaPkcs1Padding
{

    public static byte[] GetDigestWithPrefix(byte[] hash, HashAlgorithmName hashAlg) {
        return GetDigestInfoPrefix(hashAlg).Concat(hash).ToArray();
    }

    public static byte[] ApplyPkcs1V15Padding(byte[] hash, int keySizeBytes, HashAlgorithmName hashAlg)
    {
        // Get the DigestInfo prefix for the hash algorithm
        byte[] digestInfoPrefix = GetDigestInfoPrefix(hashAlg);

        if (digestInfoPrefix == null)
            throw new ArgumentException("Unsupported hash algorithm");

        int tLen = digestInfoPrefix.Length + hash.Length;

        if (keySizeBytes < tLen + 11)
            throw new ArgumentException("Key size too small for PKCS#1 v1.5 padding");

        // Construct the full DigestInfo
        byte[] digestInfo = new byte[tLen];
        Buffer.BlockCopy(digestInfoPrefix, 0, digestInfo, 0, digestInfoPrefix.Length);
        Buffer.BlockCopy(hash, 0, digestInfo, digestInfoPrefix.Length, hash.Length);

        // Build the padded message
        byte[] padded = new byte[keySizeBytes];
        padded[0] = 0x00;
        padded[1] = 0x01;

        // Fill PS with 0xFF
        int psLength = keySizeBytes - tLen - 3;
        for (int i = 0; i < psLength; i++)
            padded[2 + i] = 0xFF;

        padded[2 + psLength] = 0x00;
        Buffer.BlockCopy(digestInfo, 0, padded, 3 + psLength, tLen);

        return padded;
    }

    private static byte[] GetDigestInfoPrefix(HashAlgorithmName hashAlg)
    {
        // ASN.1 DER encoding for DigestInfo prefix for common hash algorithms
        return hashAlg.Name switch
        {
            "SHA256" => new byte[]
            {
 0x30, 0x31,
 0x30, 0x0d,
 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
 0x05, 0x00,
 0x04, 0x20
            },
            "SHA1" => new byte[]
            {
 0x30, 0x21,
 0x30, 0x09,
 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a,
 0x05, 0x00,
 0x04, 0x14
            },
            _ => null
        };
    }
}
