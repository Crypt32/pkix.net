#nullable enable
using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SysadminsLV.PKI.Cryptography;

/// <summary>
/// Represents an ML-DSA (FIPS 204) key pair: either a public key only, or a public and private key.
/// </summary>
/// <remarks>
/// <para>
/// ML-DSA signs the message itself, so there is no separate hash algorithm, pre-computed hashes are not supported
/// (<see cref="AsymmetricKeyPair.SignHash(Byte[], SignatureScheme)"/> and <see cref="AsymmetricKeyPair.VerifyHash(Byte[], Byte[], SignatureScheme)"/>
/// throw <see cref="NotSupportedException"/>), and an empty context string is used, as required by X.509 (RFC 9881).
/// Signatures are raw byte strings and are stored in signed structures as is.
/// </para>
/// <para>
/// The implementation is provided by the platform. Check <see cref="IsSupported"/> before use.
/// </para>
/// </remarks>
public sealed class MLDsaKeyPair : AsymmetricKeyPair {
    sealed record Entry(String Oid, MLDsaAlgorithm Algorithm);

    static readonly Entry[] _entries = [
        new(AlgorithmOid.ML_DSA_44, MLDsaAlgorithm.MLDsa44),
        new(AlgorithmOid.ML_DSA_65, MLDsaAlgorithm.MLDsa65),
        new(AlgorithmOid.ML_DSA_87, MLDsaAlgorithm.MLDsa87)
    ];
    readonly MLDsa key;

    MLDsaKeyPair(MLDsa key, Boolean publicOnly) : base(new Oid(getOid(key.Algorithm)), publicOnly) {
        this.key = key;
    }

    /// <summary>
    /// Gets the value that indicates whether ML-DSA is supported on the current platform.
    /// </summary>
    public static Boolean IsSupported => MLDsa.IsSupported;

    /// <summary>
    /// Gets the public key length, in bits. ML-DSA doesn't have a modulus-like key size, the length of public key
    /// is the closest equivalent and differs for each parameter set.
    /// </summary>
    public override Int32 KeySize => key.Algorithm.PublicKeySizeInBytes * 8;

    static String getOid(MLDsaAlgorithm algorithm) {
        foreach (Entry entry in _entries) {
            if (entry.Algorithm.Equals(algorithm)) {
                return entry.Oid;
            }
        }

        throw new NotSupportedException($"ML-DSA parameter set '{algorithm.Name}' is not supported.");
    }
    static MLDsaAlgorithm getAlgorithm(Oid algorithm) {
        if (algorithm is null) {
            throw new ArgumentNullException(nameof(algorithm));
        }
        foreach (Entry entry in _entries) {
            if (entry.Oid == algorithm.Value) {
                return entry.Algorithm;
            }
        }

        throw new ArgumentException($"The algorithm '{algorithm.Format(true)}' is not an ML-DSA parameter set.", nameof(algorithm));
    }

    /// <summary>
    /// Generates a new ML-DSA key pair.
    /// </summary>
    /// <param name="algorithm">Parameter set identifier: <strong>id-ml-dsa-44</strong>, <strong>id-ml-dsa-65</strong> or <strong>id-ml-dsa-87</strong>.</param>
    /// <exception cref="ArgumentNullException"><strong>algorithm</strong> is null.</exception>
    /// <exception cref="ArgumentException"><strong>algorithm</strong> is not an ML-DSA parameter set.</exception>
    /// <exception cref="PlatformNotSupportedException">ML-DSA is not supported on the current platform.</exception>
    /// <returns>Key pair that contains a private key.</returns>
    public static MLDsaKeyPair Generate(Oid algorithm) {
        return new MLDsaKeyPair(MLDsa.GenerateKey(getAlgorithm(algorithm)), false);
    }
    /// <summary>
    /// Creates a public-only key pair from a public key object.
    /// </summary>
    /// <param name="publicKey">A public key that represents ML-DSA public key.</param>
    /// <exception cref="ArgumentNullException"><strong>publicKey</strong> is null.</exception>
    /// <exception cref="ArgumentException">The public key is not an ML-DSA key.</exception>
    /// <exception cref="CryptographicException">The public key value is not valid for the parameter set.</exception>
    /// <exception cref="PlatformNotSupportedException">ML-DSA is not supported on the current platform.</exception>
    /// <returns>Key pair that contains a public key only.</returns>
    public static MLDsaKeyPair FromPublicKey(PublicKey publicKey) {
        if (publicKey is null) {
            throw new ArgumentNullException(nameof(publicKey));
        }
        // the key value is the raw public key, the algorithm identifier has no parameters.
        MLDsaAlgorithm algorithm = getAlgorithm(publicKey.Oid);

        return new MLDsaKeyPair(MLDsa.ImportMLDsaPublicKey(algorithm, publicKey.EncodedKeyValue.RawData), true);
    }
    /// <summary>
    /// Creates a public-only key pair from an ASN.1-encoded <strong>SubjectPublicKeyInfo</strong>.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded <strong>SubjectPublicKeyInfo</strong>.</param>
    /// <exception cref="ArgumentNullException"><strong>rawData</strong> is null.</exception>
    /// <exception cref="CryptographicException">The data is not a valid ML-DSA <strong>SubjectPublicKeyInfo</strong>.</exception>
    /// <exception cref="PlatformNotSupportedException">ML-DSA is not supported on the current platform.</exception>
    /// <returns>Key pair that contains a public key only.</returns>
    public static MLDsaKeyPair FromSubjectPublicKeyInfo(Byte[] rawData) {
        if (rawData is null) {
            throw new ArgumentNullException(nameof(rawData));
        }

        return new MLDsaKeyPair(MLDsa.ImportSubjectPublicKeyInfo(rawData), true);
    }
    /// <summary>
    /// Creates a key pair from an ASN.1-encoded unencrypted <strong>PrivateKeyInfo</strong> (PKCS#8). Seed, expanded key
    /// and seed with expanded key formats (RFC 9881) are accepted.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded <strong>PrivateKeyInfo</strong>.</param>
    /// <exception cref="ArgumentNullException"><strong>rawData</strong> is null.</exception>
    /// <exception cref="CryptographicException">The data is not a valid ML-DSA <strong>PrivateKeyInfo</strong>.</exception>
    /// <exception cref="PlatformNotSupportedException">ML-DSA is not supported on the current platform.</exception>
    /// <returns>Key pair that contains a private key.</returns>
    public static MLDsaKeyPair FromPkcs8PrivateKey(Byte[] rawData) {
        if (rawData is null) {
            throw new ArgumentNullException(nameof(rawData));
        }

        return new MLDsaKeyPair(MLDsa.ImportPkcs8PrivateKey(rawData), false);
    }

    // wraps a key that contains a private key, for example, the one that is acquired from a certificate. Takes ownership of the key.
    internal static MLDsaKeyPair FromPrivateKey(MLDsa key) {
        return new MLDsaKeyPair(key, false);
    }
    // raw (not SubjectPublicKeyInfo) public key, as used by composite keys
    internal static MLDsaKeyPair FromRawPublicKey(Oid algorithm, Byte[] rawPublicKey) {
        return new MLDsaKeyPair(MLDsa.ImportMLDsaPublicKey(getAlgorithm(algorithm), rawPublicKey), true);
    }
    // 32-byte seed, as used by composite keys
    internal static MLDsaKeyPair FromPrivateSeed(Oid algorithm, Byte[] seed) {
        return new MLDsaKeyPair(MLDsa.ImportMLDsaPrivateSeed(getAlgorithm(algorithm), seed), false);
    }
    internal Byte[] ExportRawPublicKey() {
        return key.ExportMLDsaPublicKey();
    }
    // throws CryptographicException if the key was imported from an expanded key only.
    internal Byte[] ExportPrivateSeed() {
        return key.ExportMLDsaPrivateSeed();
    }
    // composite algorithms use ML-DSA with a non-empty context string
    internal Byte[] SignWithContext(Byte[] data, Byte[] context) {
        return key.SignData(data, context);
    }
    internal Boolean VerifyWithContext(Byte[] data, Byte[] signature, Byte[] context) {
        return key.VerifyData(data, signature, context);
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
    /// <remarks>ML-DSA doesn't use a separate hash algorithm, <strong>hashAlgorithm</strong> is ignored.</remarks>
    /// <exception cref="NotSupportedException"><strong>alternate</strong> is true, because ML-DSA has no alternate format.</exception>
    protected override SignatureScheme CreateSignatureSchemeCore(Oid? hashAlgorithm, Boolean alternate) {
        if (alternate) {
            throw new NotSupportedException("ML-DSA keys don't have alternate signature format.");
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
    /// <remarks>ML-DSA signature is stored as is.</remarks>
    public override Byte[] EncodeSignature(Byte[] rawSignature) {
        return [.. rawSignature];
    }
    /// <inheritdoc />
    /// <remarks>ML-DSA signature is stored as is.</remarks>
    public override Byte[] DecodeSignature(Byte[] encodedSignature) {
        return [.. encodedSignature];
    }
    /// <inheritdoc />
    public override void Dispose() {
        key.Dispose();
    }
}
