#nullable enable
using System;
using System.Security.Cryptography;
using SysadminsLV.PKI.Cryptography.X509Certificates;

namespace SysadminsLV.PKI.Cryptography;

static class KeyStorageInfoExtensions {
    /// <summary>
    /// Opens an existing private key that is described by key storage information and wraps it to a key pair
    /// that is suitable for <see cref="CryptSigner"/>.
    /// </summary>
    /// <param name="keyInfo">Key storage information: provider, container and key context.</param>
    /// <exception cref="ArgumentNullException"><strong>keyInfo</strong> parameter is null.</exception>
    /// <exception cref="NotSupportedException">The key algorithm is not supported.</exception>
    /// <exception cref="CryptographicException">The key cannot be opened.</exception>
    /// <returns>
    /// Key pair. The caller owns the key pair and is responsible for disposing it. Disposing the key pair
    /// releases the key handle, but doesn't delete the key from the provider.
    /// </returns>
    internal static AsymmetricKeyPair OpenPrivateKey(this IKeyStorageInfo keyInfo) {
        if (keyInfo is null) {
            throw new ArgumentNullException(nameof(keyInfo));
        }

        CngKey cngKey;
        try {
            cngKey = CngKey.Open(
                keyInfo.KeyContainerName,
                new CngProvider(keyInfo.ProviderName),
                keyInfo.MachineContext ? CngKeyOpenOptions.MachineKey : CngKeyOpenOptions.None);
        } catch (CryptographicException) when (keyInfo.ProviderType != 0) {
            // the provider is a legacy CSP and is not available through CNG
            return openLegacyKey(keyInfo);
        }
        using (cngKey) {
            return wrapCngKey(cngKey);
        }
    }

    static AsymmetricKeyPair wrapCngKey(CngKey cngKey) {
        // key pair classes take ownership of the algorithm object. The algorithm object duplicates the key handle,
        // so the original key is released by the caller.
        if (cngKey.AlgorithmGroup == CngAlgorithmGroup.Rsa) {
            return new RsaPrivateKey(new RSACng(cngKey));
        }
        if (cngKey.AlgorithmGroup == CngAlgorithmGroup.ECDsa) {
            return new ECDsaPrivateKey(new ECDsaCng(cngKey));
        }
        if (cngKey.AlgorithmGroup == CngAlgorithmGroup.Dsa) {
            return new DsaPrivateKey(new DSACng(cngKey));
        }

        throw new NotSupportedException($"Key algorithm group '{cngKey.AlgorithmGroup}' is not supported.");
    }
    static AsymmetricKeyPair openLegacyKey(IKeyStorageInfo keyInfo) {
        var cspParams = new CspParameters(keyInfo.ProviderType, keyInfo.ProviderName, keyInfo.KeyContainerName) {
            Flags = CspProviderFlags.UseExistingKey
        };
        if (keyInfo.MachineContext) {
            cspParams.Flags |= CspProviderFlags.UseMachineKeyStore;
        }
        if (keyInfo.KeySpec != X509KeySpecFlags.AT_NONE) {
            cspParams.KeyNumber = (Int32)keyInfo.KeySpec;
        }
        switch (keyInfo.PublicKeyAlgorithm.Value) {
            case AlgorithmOid.RSA:
                var rsa = new RSACryptoServiceProvider(cspParams);
                if (rsa.PublicOnly) {
                    rsa.Dispose();
                    throw new CryptographicException("Private key cannot be found.");
                }

                return new RsaPrivateKey(rsa);
            case AlgorithmOid.DSA:
                var dsa = new DSACryptoServiceProvider(cspParams);
                if (dsa.PublicOnly) {
                    dsa.Dispose();
                    throw new CryptographicException("Private key cannot be found.");
                }

                return new DsaPrivateKey(dsa);
            default:
                throw new NotSupportedException("Key algorithm is not supported.");
        }
    }
}
