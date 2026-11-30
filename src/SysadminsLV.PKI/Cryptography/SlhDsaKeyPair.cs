#nullable enable
using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SysadminsLV.PKI.Cryptography;

/// <summary>
/// Represents an SLH-DSA (FIPS 205) key pair: either a public key only, or a public and private key.
/// </summary>
/// <remarks>
/// <para>
/// SLH-DSA signs the message itself, so there is no separate hash algorithm, pre-computed hashes are not supported
/// (<see cref="AsymmetricKeyPair.SignHash(Byte[], SignatureScheme)"/> and <see cref="AsymmetricKeyPair.VerifyHash(Byte[], Byte[], SignatureScheme)"/>
/// throw <see cref="NotSupportedException"/>), and an empty context string is used, as required by X.509.
/// Signatures are raw byte strings and are stored in signed structures as is.
/// </para>
/// <para>
/// The implementation is provided by the platform and is not available everywhere. Check <see cref="IsSupported"/> before use.
/// </para>
/// </remarks>
public sealed class SlhDsaKeyPair : AsymmetricKeyPair {
    sealed record Entry(String Oid, SlhDsaAlgorithm Algorithm);

    static readonly Entry[] _entries = [
        new(AlgorithmOid.SLH_DSA_SHA2_128S, SlhDsaAlgorithm.SlhDsaSha2_128s),
        new(AlgorithmOid.SLH_DSA_SHA2_128F, SlhDsaAlgorithm.SlhDsaSha2_128f),
        new(AlgorithmOid.SLH_DSA_SHA2_192S, SlhDsaAlgorithm.SlhDsaSha2_192s),
        new(AlgorithmOid.SLH_DSA_SHA2_192F, SlhDsaAlgorithm.SlhDsaSha2_192f),
        new(AlgorithmOid.SLH_DSA_SHA2_256S, SlhDsaAlgorithm.SlhDsaSha2_256s),
        new(AlgorithmOid.SLH_DSA_SHA2_256F, SlhDsaAlgorithm.SlhDsaSha2_256f),
        new(AlgorithmOid.SLH_DSA_SHAKE_128S, SlhDsaAlgorithm.SlhDsaShake128s),
        new(AlgorithmOid.SLH_DSA_SHAKE_128F, SlhDsaAlgorithm.SlhDsaShake128f),
        new(AlgorithmOid.SLH_DSA_SHAKE_192S, SlhDsaAlgorithm.SlhDsaShake192s),
        new(AlgorithmOid.SLH_DSA_SHAKE_192F, SlhDsaAlgorithm.SlhDsaShake192f),
        new(AlgorithmOid.SLH_DSA_SHAKE_256S, SlhDsaAlgorithm.SlhDsaShake256s),
        new(AlgorithmOid.SLH_DSA_SHAKE_256F, SlhDsaAlgorithm.SlhDsaShake256f)
    ];
    readonly SlhDsa key;

    SlhDsaKeyPair(SlhDsa key, Boolean publicOnly) : base(new Oid(getOid(key.Algorithm)), publicOnly) {
        this.key = key;
    }

    /// <summary>
    /// Gets the value that indicates whether SLH-DSA is supported on the current platform.
    /// </summary>
    public static Boolean IsSupported => SlhDsa.IsSupported;

    /// <summary>
    /// Gets the public key length, in bits. SLH-DSA doesn't have a modulus-like key size, the length of public key
    /// is the closest equivalent and differs for each parameter set.
    /// </summary>
    public override Int32 KeySize => key.Algorithm.PublicKeySizeInBytes * 8;

    static String getOid(SlhDsaAlgorithm algorithm) {
        foreach (Entry entry in _entries) {
            if (entry.Algorithm.Equals(algorithm)) {
                return entry.Oid;
            }
        }

        throw new NotSupportedException($"SLH-DSA parameter set '{algorithm.Name}' is not supported.");
    }
    static SlhDsaAlgorithm getAlgorithm(Oid algorithm) {
        if (algorithm is null) {
            throw new ArgumentNullException(nameof(algorithm));
        }
        foreach (Entry entry in _entries) {
            if (entry.Oid == algorithm.Value) {
                return entry.Algorithm;
            }
        }

        throw new ArgumentException($"The algorithm '{algorithm.Format(true)}' is not an SLH-DSA parameter set.", nameof(algorithm));
    }

    /// <summary>
    /// Generates a new SLH-DSA key pair.
    /// </summary>
    /// <param name="algorithm">Parameter set identifier, for example <strong>id-slh-dsa-sha2-128s</strong>.</param>
    /// <exception cref="ArgumentNullException"><strong>algorithm</strong> is null.</exception>
    /// <exception cref="ArgumentException"><strong>algorithm</strong> is not an SLH-DSA parameter set.</exception>
    /// <exception cref="PlatformNotSupportedException">SLH-DSA is not supported on the current platform.</exception>
    /// <returns>Key pair that contains a private key.</returns>
    public static SlhDsaKeyPair Generate(Oid algorithm) {
        return new SlhDsaKeyPair(SlhDsa.GenerateKey(getAlgorithm(algorithm)), false);
    }
    /// <summary>
    /// Creates a public-only key pair from a public key object.
    /// </summary>
    /// <param name="publicKey">A public key that represents SLH-DSA public key.</param>
    /// <exception cref="ArgumentNullException"><strong>publicKey</strong> is null.</exception>
    /// <exception cref="ArgumentException">The public key is not an SLH-DSA key.</exception>
    /// <exception cref="CryptographicException">The public key value is not valid for the parameter set.</exception>
    /// <exception cref="PlatformNotSupportedException">SLH-DSA is not supported on the current platform.</exception>
    /// <returns>Key pair that contains a public key only.</returns>
    public static SlhDsaKeyPair FromPublicKey(PublicKey publicKey) {
        if (publicKey is null) {
            throw new ArgumentNullException(nameof(publicKey));
        }
        // the key value is the raw public key, the algorithm identifier has no parameters.
        SlhDsaAlgorithm algorithm = getAlgorithm(publicKey.Oid);

        return new SlhDsaKeyPair(SlhDsa.ImportSlhDsaPublicKey(algorithm, publicKey.EncodedKeyValue.RawData), true);
    }
    /// <summary>
    /// Creates a public-only key pair from an ASN.1-encoded <strong>SubjectPublicKeyInfo</strong>.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded <strong>SubjectPublicKeyInfo</strong>.</param>
    /// <exception cref="ArgumentNullException"><strong>rawData</strong> is null.</exception>
    /// <exception cref="CryptographicException">The data is not a valid SLH-DSA <strong>SubjectPublicKeyInfo</strong>.</exception>
    /// <exception cref="PlatformNotSupportedException">SLH-DSA is not supported on the current platform.</exception>
    /// <returns>Key pair that contains a public key only.</returns>
    public static SlhDsaKeyPair FromSubjectPublicKeyInfo(Byte[] rawData) {
        if (rawData is null) {
            throw new ArgumentNullException(nameof(rawData));
        }

        return new SlhDsaKeyPair(SlhDsa.ImportSubjectPublicKeyInfo(rawData), true);
    }
    /// <summary>
    /// Creates a key pair from an ASN.1-encoded unencrypted <strong>PrivateKeyInfo</strong> (PKCS#8).
    /// </summary>
    /// <param name="rawData">ASN.1-encoded <strong>PrivateKeyInfo</strong>.</param>
    /// <exception cref="ArgumentNullException"><strong>rawData</strong> is null.</exception>
    /// <exception cref="CryptographicException">The data is not a valid SLH-DSA <strong>PrivateKeyInfo</strong>.</exception>
    /// <exception cref="PlatformNotSupportedException">SLH-DSA is not supported on the current platform.</exception>
    /// <returns>Key pair that contains a private key.</returns>
    public static SlhDsaKeyPair FromPkcs8PrivateKey(Byte[] rawData) {
        if (rawData is null) {
            throw new ArgumentNullException(nameof(rawData));
        }

        return new SlhDsaKeyPair(SlhDsa.ImportPkcs8PrivateKey(rawData), false);
    }

    // wraps a key that contains a private key, for example, the one that is acquired from a certificate. Takes ownership of the key.
    internal static SlhDsaKeyPair FromPrivateKey(SlhDsa key) {
        return new SlhDsaKeyPair(key, false);
    }

    /// <summary>
    /// Exports the public key as an ASN.1-encoded <strong>SubjectPublicKeyInfo</strong>.
    /// </summary>
    public Byte[] ExportSubjectPublicKeyInfo() {
        return key.ExportSubjectPublicKeyInfo();
    }
    /// <summary>
    /// Exports the private key as an ASN.1-encoded unencrypted <strong>PrivateKeyInfo</strong> (PKCS#8).
    /// </summary>
    /// <exception cref="InvalidOperationException">The key pair contains only public key.</exception>
    /// <exception cref="CryptographicException">The private key is not exportable.</exception>
    public Byte[] ExportPkcs8PrivateKey() {
        if (PublicOnly) {
            throw new InvalidOperationException("The key pair doesn't contain a private key.");
        }

        return key.ExportPkcs8PrivateKey();
    }

    /// <inheritdoc cref="AsymmetricKeyPair.CreateSignatureScheme" />
    /// <remarks>SLH-DSA doesn't use a separate hash algorithm, <strong>hashAlgorithm</strong> is ignored.</remarks>
    /// <exception cref="NotSupportedException"><strong>alternate</strong> is true, because SLH-DSA has no alternate format.</exception>
    protected override SignatureScheme CreateSignatureSchemeCore(Oid? hashAlgorithm, Boolean alternate) {
        if (alternate) {
            throw new NotSupportedException("SLH-DSA keys don't have alternate signature format.");
        }

        return SignatureScheme.CreateFromOid(Oid);
    }
    /// <inheritdoc />
    protected override Byte[] SignDataCore(Byte[] data, SignatureScheme scheme) {
        return key.SignData(data);
    }
    /// <inheritdoc />
    protected override Boolean VerifyDataCore(Byte[] data, Byte[] signature, SignatureScheme scheme) {
        return key.VerifyData(data, signature);
    }
    /// <inheritdoc />
    /// <remarks>SLH-DSA signature is stored as is.</remarks>
    public override Byte[] EncodeSignature(Byte[] rawSignature) {
        return [.. rawSignature];
    }
    /// <inheritdoc />
    /// <remarks>SLH-DSA signature is stored as is.</remarks>
    public override Byte[] DecodeSignature(Byte[] encodedSignature) {
        return [.. encodedSignature];
    }
    /// <inheritdoc />
    public override void Dispose() {
        key.Dispose();
    }
}
