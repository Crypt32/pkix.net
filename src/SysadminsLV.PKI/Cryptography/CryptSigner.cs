#nullable enable
using System;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SysadminsLV.PKI.Cryptography;

/// <summary>
/// Represents a cross-platform digital signature generator and validator.
/// </summary>
public class CryptSigner : ICryptSigner {
    const String DEFAULT_HASH_ALG = AlgorithmOid.SHA256;

    readonly Boolean _ownsKeyPairs;
    AsymmetricKeyPair? pubKeyPair, privKeyPair;
    SignatureScheme scheme;

    Boolean isRsa => PublicKeyAlgorithm.Value == AlgorithmOid.RSA;

    CryptSigner(
        AsymmetricKeyPair keyPair,
        SignatureScheme? signatureScheme,
        Oid? hashingAlgorithm,
        X509Certificate2? certificate,
        Boolean ownsKeyPairs) {
        _ownsKeyPairs = ownsKeyPairs;
        SignerCertificate = certificate;
        PublicKeyAlgorithm = setKeyPair(keyPair);
        try {
            scheme = signatureScheme is null
                ? keyPair.CreateSignatureScheme(resolveHashAlgorithm(hashingAlgorithm))
                : validateScheme(signatureScheme);
        } catch {
            // do not leak the key pair that was created for the signer
            if (ownsKeyPairs) {
                keyPair.Dispose();
            }

            throw;
        }
    }
    /// <summary>
    /// Initializes a new instance of <strong>CryptSigner</strong> from an asymmetric key pair and optional
    /// hashing algorithm.
    /// </summary>
    /// <param name="keyPair">An asymmetric key instance.</param>
    /// <param name="hashingAlgorithm">Optional hashing algorithm. Default is <strong>SHA256</strong>.</param>
    /// <exception cref="ArgumentNullException"><strong>keyPair</strong> parameter is null.</exception>
    /// <exception cref="ArgumentException">
    ///     <strong>hashingAlgorithm</strong> is not a valid hash algorithm or signature algorithm identifier.
    /// </exception>
    /// <remarks>The signer doesn't take ownership of <strong>keyPair</strong>. The caller is responsible for disposing it.</remarks>
    [Obsolete("Use CryptSigner.CreateSigner or CryptSigner.CreateVerifier instead.")]
    public CryptSigner(AsymmetricKeyPair keyPair, Oid? hashingAlgorithm = null)
        : this(requireKeyPair(keyPair), null, hashingAlgorithm, null, false) { }
    /// <summary>
    /// Initializes a new instance of <strong>CryptSigner</strong> from an asymmetric key pair and a signature scheme.
    /// </summary>
    /// <param name="keyPair">An asymmetric key instance.</param>
    /// <param name="signatureScheme">Signature scheme.</param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>keyPair</strong> or <strong>signatureScheme</strong> parameter is null.
    /// </exception>
    /// <exception cref="NotSupportedException">The scheme is not applicable to the key algorithm.</exception>
    /// <remarks>The signer doesn't take ownership of <strong>keyPair</strong>. The caller is responsible for disposing it.</remarks>
    [Obsolete("Use CryptSigner.CreateSigner or CryptSigner.CreateVerifier instead.")]
    public CryptSigner(AsymmetricKeyPair keyPair, SignatureScheme signatureScheme)
        : this(requireKeyPair(keyPair), requireScheme(signatureScheme), null, null, false) { }
    /// <summary>
    /// Initializes a new instance of the <strong>CryptSigner</strong> class from signer certificate and
    /// client-provided hash algorithm.
    /// </summary>
    /// <param name="certificate">Signer certificate with associated private key.</param>
    /// <param name="hashingAlgorithm">Optional hash algorithm. Default is <strong>SHA256</strong>.</param>
    /// <exception cref="ArgumentException">
    ///     <strong>hashingAlgorithm</strong> parameter contains invalid hash algorithm identifier.
    /// </exception>
    /// <exception cref="ArgumentNullException"><strong>certificate</strong> parameter is null.</exception>
    /// <remarks>Hash algorithm is ignored for DSA keys and is automatically set to 'SHA1'.</remarks>
    [Obsolete("Use CryptSigner.CreateSigner or CryptSigner.CreateVerifier instead.")]
    public CryptSigner(X509Certificate2 certificate, Oid? hashingAlgorithm = null)
        : this(getKeyPair(certificate), null, hashingAlgorithm, certificate, true) { }
    /// <summary>
    /// Initializes a new instance of the <strong>CryptSigner</strong> class from signer certificate and a signature scheme.
    /// </summary>
    /// <param name="certificate">Signer certificate with associated private key.</param>
    /// <param name="signatureScheme">Signature scheme.</param>
    /// <exception cref="ArgumentNullException">
    /// <strong>certificate</strong> or <strong>signatureScheme</strong> parameter is null.
    /// </exception>
    /// <exception cref="NotSupportedException">
    /// The scheme is not applicable to the key algorithm of the certificate.
    /// </exception>
    [Obsolete("Use CryptSigner.CreateSigner or CryptSigner.CreateVerifier instead.")]
    public CryptSigner(X509Certificate2 certificate, SignatureScheme signatureScheme)
        : this(getKeyPair(certificate), requireScheme(signatureScheme), null, certificate, true) { }

    static AsymmetricKeyPair requireKeyPair(AsymmetricKeyPair? keyPair) {
        return keyPair ?? throw new ArgumentNullException(nameof(keyPair));
    }
    static SignatureScheme requireScheme(SignatureScheme? signatureScheme) {
        return signatureScheme ?? throw new ArgumentNullException(nameof(signatureScheme));
    }
    static AsymmetricKeyPair getKeyPair(X509Certificate2? certificate) {
        if (certificate is null) {
            throw new ArgumentNullException(nameof(certificate));
        }

        return certificate.PublicKey.GetAsymmetricKeyPair();
    }

    /// <summary>
    /// Creates a signer from an asymmetric key pair that contains a private key.
    /// </summary>
    /// <param name="keyPair">An asymmetric key pair.</param>
    /// <param name="hashAlgorithm">
    /// Optional hash algorithm. Default is <strong>SHA256</strong>. The default signature scheme of the key
    /// algorithm is used: PKCS#1 v1.5 for RSA, plain ECDSA and DSA. A signature algorithm identifier, such as
    /// <strong>sha256RSA</strong>, is accepted too: only its hash algorithm is used. The parameter is ignored by
    /// algorithms that don't use a separate hash algorithm, such as ML-DSA and SLH-DSA.
    /// </param>
    /// <exception cref="ArgumentNullException"><strong>keyPair</strong> parameter is null.</exception>
    /// <exception cref="ArgumentException">
    /// <strong>hashAlgorithm</strong> is not a valid hash algorithm or signature algorithm identifier.
    /// </exception>
    /// <exception cref="NotSupportedException">The key algorithm doesn't support signature schemes.</exception>
    /// <returns>Signer.</returns>
    /// <remarks>
    /// The signer doesn't take ownership of <strong>keyPair</strong>. The caller is responsible for disposing it.
    /// If the key pair is public-only, signing operations throw <see cref="InvalidOperationException"/>.
    /// </remarks>
    public static CryptSigner CreateSigner(AsymmetricKeyPair keyPair, Oid? hashAlgorithm = null) {
        return new CryptSigner(requireKeyPair(keyPair), null, hashAlgorithm, null, false);
    }
    /// <summary>
    /// Creates a signer from an asymmetric key pair that contains a private key and a signature scheme.
    /// </summary>
    /// <param name="keyPair">An asymmetric key pair.</param>
    /// <param name="scheme">Signature scheme.</param>
    /// <exception cref="ArgumentNullException"><strong>keyPair</strong> or <strong>scheme</strong> parameter is null.</exception>
    /// <exception cref="NotSupportedException">The scheme is not applicable to the key algorithm.</exception>
    /// <returns>Signer.</returns>
    /// <remarks>The signer doesn't take ownership of <strong>keyPair</strong>. The caller is responsible for disposing it.</remarks>
    public static CryptSigner CreateSigner(AsymmetricKeyPair keyPair, SignatureScheme scheme) {
        return new CryptSigner(requireKeyPair(keyPair), requireScheme(scheme), null, null, false);
    }
    /// <summary>
    /// Creates a signer from a certificate with associated private key.
    /// </summary>
    /// <param name="certificate">Signer certificate with associated private key.</param>
    /// <param name="hashAlgorithm">
    /// Optional hash algorithm. Default is <strong>SHA256</strong>, see
    /// <see cref="CreateSigner(AsymmetricKeyPair, Oid)"/> for details. Hash algorithm is ignored for DSA keys and is
    /// automatically set to <strong>SHA1</strong>.
    /// </param>
    /// <exception cref="ArgumentNullException"><strong>certificate</strong> parameter is null.</exception>
    /// <exception cref="ArgumentException">
    /// <strong>hashAlgorithm</strong> is not a valid hash algorithm or signature algorithm identifier.
    /// </exception>
    /// <exception cref="NotSupportedException">The key algorithm of the certificate is not supported.</exception>
    /// <returns>Signer.</returns>
    /// <remarks>
    /// <para>
    /// The private key is acquired when the first signing operation is performed. The signer owns the key pairs that
    /// it creates and releases them in <see cref="Dispose()"/>.
    /// </para>
    /// <para>
    /// Composite ML-DSA certificates are a special case: platform key stores don't support composite private keys,
    /// so the private key can't be acquired from the certificate. Such signer can be used to verify signatures, but
    /// signing operations throw <see cref="NotSupportedException"/>. To sign with a composite key, use
    /// <see cref="CreateSigner(AsymmetricKeyPair, SignatureScheme)"/> with a <see cref="CompositeKeyPair"/>.
    /// </para>
    /// </remarks>
    public static CryptSigner CreateSigner(X509Certificate2 certificate, Oid? hashAlgorithm = null) {
        return new CryptSigner(getKeyPair(certificate), null, hashAlgorithm, certificate, true);
    }
    /// <summary>
    /// Creates a signer from a certificate with associated private key and a signature scheme.
    /// </summary>
    /// <param name="certificate">Signer certificate with associated private key.</param>
    /// <param name="scheme">Signature scheme.</param>
    /// <exception cref="ArgumentNullException"><strong>certificate</strong> or <strong>scheme</strong> parameter is null.</exception>
    /// <exception cref="NotSupportedException">The scheme is not applicable to the key algorithm of the certificate.</exception>
    /// <returns>Signer.</returns>
    /// <remarks>
    /// <para>
    /// The private key is acquired when the first signing operation is performed. The signer owns the key pairs that
    /// it creates and releases them in <see cref="Dispose()"/>.
    /// </para>
    /// <para>
    /// Composite ML-DSA certificates are a special case: platform key stores don't support composite private keys,
    /// so the private key can't be acquired from the certificate. Such signer can be used to verify signatures, but
    /// signing operations throw <see cref="NotSupportedException"/>. To sign with a composite key, use
    /// <see cref="CreateSigner(AsymmetricKeyPair, SignatureScheme)"/> with a <see cref="CompositeKeyPair"/>.
    /// </para>
    /// </remarks>
    public static CryptSigner CreateSigner(X509Certificate2 certificate, SignatureScheme scheme) {
        return new CryptSigner(getKeyPair(certificate), requireScheme(scheme), null, certificate, true);
    }
    /// <summary>
    /// Creates a signature validation object from an asymmetric key pair.
    /// </summary>
    /// <param name="keyPair">An asymmetric key pair. Only its public portion is used.</param>
    /// <param name="hashAlgorithm">Optional hash algorithm, see <see cref="CreateSigner(AsymmetricKeyPair, Oid)"/>.</param>
    /// <exception cref="ArgumentNullException"><strong>keyPair</strong> parameter is null.</exception>
    /// <exception cref="ArgumentException">
    /// <strong>hashAlgorithm</strong> is not a valid hash algorithm or signature algorithm identifier.
    /// </exception>
    /// <returns>Signature validation object.</returns>
    /// <remarks>The object doesn't take ownership of <strong>keyPair</strong>. The caller is responsible for disposing it.</remarks>
    public static ICryptVerifier CreateVerifier(AsymmetricKeyPair keyPair, Oid? hashAlgorithm = null) {
        return new CryptSigner(requireKeyPair(keyPair), null, hashAlgorithm, null, false);
    }
    /// <summary>
    /// Creates a signature validation object from an asymmetric key pair and a signature scheme.
    /// </summary>
    /// <param name="keyPair">An asymmetric key pair. Only its public portion is used.</param>
    /// <param name="scheme">Signature scheme.</param>
    /// <exception cref="ArgumentNullException"><strong>keyPair</strong> or <strong>scheme</strong> parameter is null.</exception>
    /// <exception cref="NotSupportedException">The scheme is not applicable to the key algorithm.</exception>
    /// <returns>Signature validation object.</returns>
    /// <remarks>The object doesn't take ownership of <strong>keyPair</strong>. The caller is responsible for disposing it.</remarks>
    public static ICryptVerifier CreateVerifier(AsymmetricKeyPair keyPair, SignatureScheme scheme) {
        return new CryptSigner(requireKeyPair(keyPair), requireScheme(scheme), null, null, false);
    }
    /// <summary>
    /// Creates a signature validation object from a public key.
    /// </summary>
    /// <param name="publicKey">Public key that is used to verify signatures.</param>
    /// <param name="hashAlgorithm">Optional hash algorithm, see <see cref="CreateSigner(AsymmetricKeyPair, Oid)"/>.</param>
    /// <exception cref="ArgumentNullException"><strong>publicKey</strong> parameter is null.</exception>
    /// <exception cref="ArgumentException">
    /// <strong>hashAlgorithm</strong> is not a valid hash algorithm or signature algorithm identifier.
    /// </exception>
    /// <exception cref="NotSupportedException">The key algorithm is not supported.</exception>
    /// <returns>Signature validation object.</returns>
    /// <remarks>The object owns the key pair that it creates and releases it in <see cref="Dispose()"/>.</remarks>
    public static ICryptVerifier CreateVerifier(PublicKey publicKey, Oid? hashAlgorithm = null) {
        return new CryptSigner(getKeyPair(publicKey), null, hashAlgorithm, null, true);
    }
    /// <summary>
    /// Creates a signature validation object from a public key and a signature scheme.
    /// </summary>
    /// <param name="publicKey">Public key that is used to verify signatures.</param>
    /// <param name="scheme">Signature scheme.</param>
    /// <exception cref="ArgumentNullException"><strong>publicKey</strong> or <strong>scheme</strong> parameter is null.</exception>
    /// <exception cref="NotSupportedException">The scheme is not applicable to the key algorithm.</exception>
    /// <returns>Signature validation object.</returns>
    /// <remarks>The object owns the key pair that it creates and releases it in <see cref="Dispose()"/>.</remarks>
    public static ICryptVerifier CreateVerifier(PublicKey publicKey, SignatureScheme scheme) {
        return new CryptSigner(getKeyPair(publicKey), requireScheme(scheme), null, null, true);
    }
    /// <summary>
    /// Creates a signature validation object from a certificate.
    /// </summary>
    /// <param name="certificate">Certificate whose public key is used to verify signatures.</param>
    /// <param name="hashAlgorithm">Optional hash algorithm, see <see cref="CreateSigner(AsymmetricKeyPair, Oid)"/>.</param>
    /// <exception cref="ArgumentNullException"><strong>certificate</strong> parameter is null.</exception>
    /// <exception cref="ArgumentException">
    /// <strong>hashAlgorithm</strong> is not a valid hash algorithm or signature algorithm identifier.
    /// </exception>
    /// <exception cref="NotSupportedException">The key algorithm of the certificate is not supported.</exception>
    /// <returns>Signature validation object.</returns>
    /// <remarks>The object owns the key pair that it creates and releases it in <see cref="Dispose()"/>.</remarks>
    public static ICryptVerifier CreateVerifier(X509Certificate2 certificate, Oid? hashAlgorithm = null) {
        return CreateVerifier(getPublicKey(certificate), hashAlgorithm);
    }
    /// <summary>
    /// Creates a signature validation object from a certificate and a signature scheme.
    /// </summary>
    /// <param name="certificate">Certificate whose public key is used to verify signatures.</param>
    /// <param name="scheme">Signature scheme.</param>
    /// <exception cref="ArgumentNullException"><strong>certificate</strong> or <strong>scheme</strong> parameter is null.</exception>
    /// <exception cref="NotSupportedException">The scheme is not applicable to the key algorithm of the certificate.</exception>
    /// <returns>Signature validation object.</returns>
    /// <remarks>The object owns the key pair that it creates and releases it in <see cref="Dispose()"/>.</remarks>
    public static ICryptVerifier CreateVerifier(X509Certificate2 certificate, SignatureScheme scheme) {
        return CreateVerifier(getPublicKey(certificate), scheme);
    }
    static AsymmetricKeyPair getKeyPair(PublicKey? publicKey) {
        if (publicKey is null) {
            throw new ArgumentNullException(nameof(publicKey));
        }

        return publicKey.GetAsymmetricKeyPair();
    }
    static PublicKey getPublicKey(X509Certificate2? certificate) {
        if (certificate is null) {
            throw new ArgumentNullException(nameof(certificate));
        }

        return certificate.PublicKey;
    }

    /// <summary>
    /// Gets the certificate associated with the current instance of <strong>CryptSigner</strong>.
    /// </summary>
    public X509Certificate2? SignerCertificate { get; private set; }
    /// <summary>
    /// Gets public key algorithm.
    /// </summary>
    public Oid PublicKeyAlgorithm { get; }
    /// <summary>
    /// Gets or sets the hashing algorithm that is used to calculate the hash during signing or signature verification
    /// processes. Assigning a new value rebuilds the current <see cref="SignatureScheme"/> with the new hash algorithm
    /// and keeps its kind (classic, RSASSA-PSS, specifiedECDSA or NoSign).
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is null.</exception>
    /// <exception cref="ArgumentException">The value is not a valid hash algorithm identifier.</exception>
    /// <remarks>
    /// The getter returns <strong>null</strong> if the signature algorithm doesn't use a separate hash algorithm, for example
    /// ML-DSA and SLH-DSA. The setter doesn't accept null.
    /// </remarks>
    public Oid? HashingAlgorithm {
        get => scheme.HashAlgorithm;
        set {
            if (value is null) {
                throw new ArgumentNullException(nameof(value));
            }

            scheme = withHashAlgorithm(resolveHashAlgorithm(value));
        }
    }
    /// <summary>
    /// Gets resulting signature algorithm identifier.
    /// </summary>
    public Oid SignatureAlgorithm => scheme.AlgorithmId;
    /// <summary>
    /// Gets or sets signature padding scheme for RSA signature creation and validation.
    /// Default is <strong>PKCS1</strong>.
    /// </summary>
    /// <remarks>The property is ignored for non-RSA keys and for NoSign schemes.</remarks>
    [Obsolete("Use SignatureScheme property with SignatureScheme.CreatePss instead.")]
    public RSASignaturePadding PaddingScheme {
        get => scheme.Parameters is RsaPssParameters ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;
        set {
            if (value is null) {
                throw new ArgumentNullException(nameof(value));
            }
            if (!isRsa || scheme.IsNoSign) {
                return;
            }

            scheme = value == RSASignaturePadding.Pss
                ? SignatureScheme.CreatePss(requireHashAlgorithm(scheme))
                : getVerificationKey().CreateSignatureScheme(scheme.HashAlgorithm);
        }
    }
    /// <summary>
    /// Gets or sets the size, in bytes, of the random salt to use for the PSS padding.
    /// Default value matches the hash output length: 16 bytes for MD5, 20 bytes for SHA1, 32 bytes for
    /// SHA256, 48 bytes for SHA384 and 64 bytes for SHA512 hashing algorithm.
    /// </summary>
    /// <exception cref="NotSupportedException">
    /// The value is not equal to the hash length. The cross-platform implementation supports only this salt length.
    /// </exception>
    /// <remarks>The property is ignored for non-RSA keys. For non-RSA keys the getter returns zero.</remarks>
    [Obsolete("Use SignatureScheme property with SignatureScheme.CreatePss instead.")]
    public Int32 PssSaltByteCount {
        get {
            if (scheme.Parameters is RsaPssParameters pss) {
                return pss.SaltLength;
            }

            return isRsa && !scheme.IsNoSign
                ? getHashLength(requireHashAlgorithm(scheme).Value!)
                : 0;
        }
        set {
            if (!isRsa) {
                return;
            }
            if (value != getHashLength(requireHashAlgorithm(scheme).Value!)) {
                throw new NotSupportedException("The cross-platform implementation supports only the PSS salt length that is equal to the hash length.");
            }
        }
    }
    /// <summary>
    /// Gets or sets the signature scheme of the signer. The scheme defines the hash algorithm of the signer.
    /// Assigning <strong>null</strong> resets the signer to the default scheme of the key algorithm with the current
    /// hash algorithm: PKCS#1 v1.5 for RSA, plain ECDSA, DSA.
    /// </summary>
    /// <exception cref="NotSupportedException">
    /// The scheme is not applicable to the signer's key algorithm.
    /// </exception>
    /// <remarks>
    /// NoSign schemes (<strong>sha256NoSign</strong> and so on) are accepted for any key. A signer with NoSign scheme
    /// can verify "signatures" (plain hashes) and cannot sign.
    /// </remarks>
    public SignatureScheme SignatureScheme {
        get => scheme;
        set => scheme = value is null
            ? getVerificationKey().CreateSignatureScheme(scheme.HashAlgorithm)
            : validateScheme(value);
    }

    // returns public key algorithm
    Oid setKeyPair(AsymmetricKeyPair keyPair) {
        // private key pair is capable of signature verification too.
        pubKeyPair = keyPair;
        if (!keyPair.PublicOnly) {
            privKeyPair = keyPair;
        }

        return keyPair.Oid;
    }
    SignatureScheme validateScheme(SignatureScheme value) {
        if (value.IsNoSign) {
            return value;
        }
        if (value.KeyAlgorithm?.Value != PublicKeyAlgorithm.Value) {
            throw new NotSupportedException($"The scheme '{value.AlgorithmId.Format(true)}' is not applicable to the signer's key algorithm.");
        }
        // a scheme without hash algorithm (pure ML-DSA, SLH-DSA) is valid. Its key algorithm is checked above
        // and the key pair rejects hash-based operations on a scheme that has no hash.

        return value;
    }
    static Oid requireHashAlgorithm(SignatureScheme value) {
        return value.HashAlgorithm
               ?? throw new NotSupportedException($"The scheme '{value.AlgorithmId.Format(true)}' is not based on a separate hash algorithm.");
    }
    static Byte[] computeNullSignedHash(SignatureScheme value, Byte[] data) {
        return HashUtils.ComputeHash(requireHashAlgorithm(value), data);
    }
    // rebuilds the current scheme with another hash algorithm
    SignatureScheme withHashAlgorithm(Oid hashAlgorithm) {
        if (scheme.IsNoSign) {
            return SignatureScheme.CreateNoSign(hashAlgorithm);
        }

        return scheme.Parameters switch {
            RsaPssParameters => SignatureScheme.CreatePss(hashAlgorithm),
            SpecifiedEcdsaParameters => SignatureScheme.CreateSpecifiedEcdsa(hashAlgorithm),
            _ => getVerificationKey().CreateSignatureScheme(hashAlgorithm)
        };
    }
    // accepts hash algorithm identifier or signature algorithm identifier (only the hash algorithm is used).
    Oid resolveHashAlgorithm(Oid? value) {
        value ??= new Oid(DEFAULT_HASH_ALG);
        Oid hash;
        try {
            hash = Oid.FromOidValue(value.Value!, OidGroup.HashAlgorithm);
        } catch (CryptographicException) {
            hash = getHashOfSignatureAlgorithm(value);
        }

        // force SHA1 for DSA keys
        return PublicKeyAlgorithm.Value == AlgorithmOid.DSA ? new Oid(AlgorithmOid.SHA1) : hash;
    }
    static Oid getHashOfSignatureAlgorithm(Oid signatureAlgorithm) {
        try {
            return SignatureScheme.Decode(new AlgorithmIdentifier(signatureAlgorithm, null)).HashAlgorithm
                   ?? throw new ArgumentException("Invalid signature algorithm");
        } catch (NotSupportedException ex) {
            throw new ArgumentException("Invalid signature algorithm", ex);
        }
    }
    static Int32 getHashLength(String hashOid) {
        return hashOid switch {
            AlgorithmOid.MD5    => 16,
            AlgorithmOid.SHA1   => 20,
            AlgorithmOid.SHA256 => 32,
            AlgorithmOid.SHA384 => 48,
            AlgorithmOid.SHA512 => 64,
            _                   => 0
        };
    }

    /// <summary>
    /// Loads a private key pair that is associated with the signer certificate. The private key is acquired lazily on
    /// first signing operation. Derived classes can override this method to provide platform-specific key pairs
    /// (for example, CNG-based).
    /// </summary>
    /// <param name="certificate">Signer certificate.</param>
    /// <returns>
    /// Private key pair, or <strong>null</strong> if the certificate doesn't have an accessible private key.
    /// The signer takes ownership of the returned key pair.
    /// </returns>
    protected virtual AsymmetricKeyPair? AcquirePrivateKeyPair(X509Certificate2 certificate) {
        switch (PublicKeyAlgorithm.Value) {
            case AlgorithmOid.ECC:
                ECDsa? ecdsa = certificate.GetECDsaPrivateKey();

                return ecdsa is null ? null : new ECDsaPrivateKey(ecdsa);
            case AlgorithmOid.RSA:
                RSA? rsa = certificate.GetRSAPrivateKey();

                return rsa is null ? null : new RsaPrivateKey(rsa);
            case AlgorithmOid.DSA:
                // .NET Standard 2.0 doesn't have X509Certificate2.GetDSAPrivateKey() extension method.
                return certificate.PrivateKey is DSA dsa ? new DsaPrivateKey(dsa) : null;
            case AlgorithmOid.ML_DSA_44:
            case AlgorithmOid.ML_DSA_65:
            case AlgorithmOid.ML_DSA_87:
                return acquireMLDsaPrivateKey(certificate);
            case AlgorithmOid.SLH_DSA_SHA2_128S:
            case AlgorithmOid.SLH_DSA_SHA2_128F:
            case AlgorithmOid.SLH_DSA_SHA2_192S:
            case AlgorithmOid.SLH_DSA_SHA2_192F:
            case AlgorithmOid.SLH_DSA_SHA2_256S:
            case AlgorithmOid.SLH_DSA_SHA2_256F:
            case AlgorithmOid.SLH_DSA_SHAKE_128S:
            case AlgorithmOid.SLH_DSA_SHAKE_128F:
            case AlgorithmOid.SLH_DSA_SHAKE_192S:
            case AlgorithmOid.SLH_DSA_SHAKE_192F:
            case AlgorithmOid.SLH_DSA_SHAKE_256S:
            case AlgorithmOid.SLH_DSA_SHAKE_256F:
                return acquireSlhDsaPrivateKey(certificate);
            default:
                if (SignatureSchemeRegistry.FindComposite(PublicKeyAlgorithm.Value!) is not null) {
                    throw new NotSupportedException(
                        $"The private key of the composite ML-DSA certificate ({PublicKeyAlgorithm.Format(true)}) can't be acquired from the certificate: " +
                        $"platform key stores don't support composite keys. Create a signer from the {nameof(CompositeKeyPair)} that is loaded from a key file or created in memory, " +
                        $"for example by using {nameof(CreateSigner)}({nameof(CompositeKeyPair)}, {nameof(SignatureScheme)}).");
                }

                return null;
        }
    }
    // PQC types come from Microsoft.Bcl.Cryptography, which may be absent at runtime on hosts that don't reference the package.
    // These calls are isolated in separate methods, so that classic algorithms don't depend on the assembly (JIT resolves types per method).
    [MethodImpl(MethodImplOptions.NoInlining)]
    static AsymmetricKeyPair? acquireMLDsaPrivateKey(X509Certificate2 certificate) {
        MLDsa? key = certificate.GetMLDsaPrivateKey();

        return key is null ? null : MLDsaKeyPair.FromPrivateKey(key);
    }
    [MethodImpl(MethodImplOptions.NoInlining)]
    static AsymmetricKeyPair? acquireSlhDsaPrivateKey(X509Certificate2 certificate) {
        SlhDsa? key = certificate.GetSlhDsaPrivateKey();

        return key is null ? null : SlhDsaKeyPair.FromPrivateKey(key);
    }
    void acquirePrivateKey() {
        // do not load private key again if it is already loaded
        if (privKeyPair is not null || SignerCertificate is null || !SignerCertificate.HasPrivateKey) {
            return;
        }
        privKeyPair = AcquirePrivateKeyPair(SignerCertificate);
    }
    AsymmetricKeyPair getSigningKey() {
        if (scheme.IsNoSign) {
            throw new NotSupportedException($"The scheme '{scheme.AlgorithmId.Format(true)}' doesn't use a key, there is nothing to sign with.");
        }
        acquirePrivateKey();

        return privKeyPair ?? throw new InvalidOperationException("The signer doesn't have a private key.");
    }
    AsymmetricKeyPair getVerificationKey() {
        return pubKeyPair ?? throw new InvalidOperationException("The signer doesn't have a public key.");
    }

    // null-signed: the "signature" is a plain hash of data (see SignedContentBlob.Hash)
    static Boolean verifyNullSigned(Byte[] hash, Byte[] signature) {
        // performs exact binary comparison
        return hash.SequenceEqual(signature);
    }

    /// <summary>
    /// Signs the data with signer's private key and specified hash algorithm.
    /// </summary>
    /// <param name="message">Raw message to sign.</param>
    /// <exception cref="ArgumentNullException"><strong>message</strong> parameter is null.</exception>
    /// <exception cref="InvalidOperationException">The signer doesn't have a private key.</exception>
    /// <exception cref="NotSupportedException">
    /// The signer uses NoSign scheme, or PSS salt length is not equal to the hash length.
    /// </exception>
    /// <returns>Raw signature.</returns>
    /// <remarks>For DSA private key only SHA1 hash is used.</remarks>
    public Byte[] SignData(Byte[] message) {
        if (message is null) {
            throw new ArgumentNullException(nameof(message));
        }

        return getSigningKey().SignData(message, scheme);
    }
    /// <summary>
    /// Signs the hash with signer's private key.
    /// </summary>
    /// <param name="hash">Hash to sign.</param>
    /// <exception cref="ArgumentNullException"><strong>hash</strong> parameter is null.</exception>
    /// <exception cref="InvalidOperationException">The signer doesn't have a private key.</exception>
    /// <exception cref="NotSupportedException">
    /// The signer uses NoSign scheme, or PSS salt length is not equal to the hash length.
    /// </exception>
    /// <returns>Raw signature.</returns>
    [Obsolete("Use SignData instead. Signing pre-computed hashes is not supported by all signature algorithms.")]
    public Byte[] SignHash(Byte[] hash) {
        if (hash is null) {
            throw new ArgumentNullException(nameof(hash));
        }

        return getSigningKey().SignHash(hash, scheme);
    }
    /// <summary>
    /// Verifies that the specified signature matches the specified hash.
    /// </summary>
    /// <param name="message">The data that was signed.</param>
    /// <param name="signature">The signature data to be verified.</param>
    /// <exception cref="ArgumentNullException">
    /// <strong>message</strong> or <strong>signature</strong> parameter is null.
    /// </exception>
    /// <exception cref="NotSupportedException">PSS salt length is not equal to the hash length.</exception>
    /// <returns>
    /// <strong>True</strong> if hash matches the one stored in signature, otherwise <strong>False</strong>.
    /// </returns>
    public Boolean VerifyData(Byte[] message, Byte[] signature) {
        if (message is null) {
            throw new ArgumentNullException(nameof(message));
        }
        if (signature is null) {
            throw new ArgumentNullException(nameof(signature));
        }
        if (scheme.IsNoSign) {
            return verifyNullSigned(computeNullSignedHash(scheme, message), signature);
        }

        return getVerificationKey().VerifyData(message, signature, scheme);
    }
    /// <summary>
    /// Verifies that the specified signature matches the specified hash.
    /// </summary>
    /// <param name="hash">The hash value of the signed data.</param>
    /// <param name="signature">The signature data to be verified.</param>
    /// <exception cref="ArgumentNullException">
    /// <strong>hash</strong> or <strong>signature</strong> parameter is null.
    /// </exception>
    /// <exception cref="NotSupportedException">PSS salt length is not equal to the hash length.</exception>
    /// <returns>
    /// <strong>True</strong> if hash matches the one stored in signature, otherwise <strong>False</strong>.
    /// </returns>
    [Obsolete("Use VerifyData instead. Verifying pre-computed hashes is not supported by all signature algorithms.")]
    public Boolean VerifyHash(Byte[] hash, Byte[] signature) {
        if (hash is null) {
            throw new ArgumentNullException(nameof(hash));
        }
        if (signature is null) {
            throw new ArgumentNullException(nameof(signature));
        }
        if (scheme.IsNoSign) {
            return verifyNullSigned(hash, signature);
        }

        return getVerificationKey().VerifyHash(hash, signature, scheme);
    }
    /// <summary>
    /// Verifies signature of a signed blob by using specified public key.
    /// </summary>
    /// <param name="blob">Signed blob.</param>
    /// <param name="publicKey">Public key that is used to verify the signature.</param>
    /// <exception cref="ArgumentNullException"><strong>blob</strong> or <strong>publicKey</strong> parameter is null.</exception>
    /// <exception cref="InvalidOperationException">The blob is not signed.</exception>
    /// <exception cref="NotSupportedException">
    /// The signature algorithm of the blob is unknown or is not applicable to the public key.
    /// </exception>
    /// <returns>
    /// <strong>True</strong> if the signature is valid, otherwise <strong>False</strong>.
    /// </returns>
    /// <remarks>
    /// This method is suitable to validate certificate signing requests (CSR) or other data
    /// when signing key pair exist outside X.509 certificate object.
    /// </remarks>
    public static Boolean VerifyData(SignedContentBlob blob, PublicKey publicKey) {
        if (blob is null) {
            throw new ArgumentNullException(nameof(blob));
        }
        if (publicKey is null) {
            throw new ArgumentNullException(nameof(publicKey));
        }
        if (blob.BlobType != ContentBlobType.SignedBlob) {
            throw new InvalidOperationException("The blob is not signed.");
        }

        SignatureScheme blobScheme = SignatureScheme.Decode(blob.SignatureAlgorithm);
        Byte[] signature = blob.Signature.GetValue().ToArray();
        if (blobScheme.IsNoSign) {
            return verifyNullSigned(computeNullSignedHash(blobScheme, blob.ToBeSignedData), signature);
        }
        using AsymmetricKeyPair key = publicKey.GetAsymmetricKeyPair();

        return key.VerifyData(blob.ToBeSignedData, key.DecodeSignature(signature), blobScheme);
    }
    /// <summary>
    /// Encodes a raw signature that was produced by <see cref="SignData"/> to the format that is stored
    /// in the signature field of signed structures.
    /// </summary>
    internal Byte[] EncodeSignature(Byte[] rawSignature) {
        return getVerificationKey().EncodeSignature(rawSignature);
    }

    /// <summary>
    /// Gets ASN-encoded algorithm identifier based on current configuration.
    /// </summary>
    /// <param name="alternate">
    /// Specifies whether alternate signature format is used. This parameter has meaning only for
    /// ECDSA keys. Otherwise, the parameter is ignored. Default value is <strong>false</strong>.
    /// </param>
    /// <returns>ASN-encoded algorithm identifier.</returns>
    [Obsolete("Use GetAlgorithmIdentifier() or SignatureScheme property instead.")]
    public AlgorithmIdentifier GetAlgorithmIdentifier(Boolean alternate = false) {
        if (alternate && PublicKeyAlgorithm.Value == AlgorithmOid.ECC) {
            return SignatureScheme.CreateSpecifiedEcdsa(requireHashAlgorithm(scheme)).ToAlgorithmIdentifier();
        }

        return GetAlgorithmIdentifier();
    }
    /// <summary>
    /// Gets ASN-encoded algorithm identifier based on current configuration.
    /// </summary>
    /// <returns>ASN-encoded algorithm identifier.</returns>
    public AlgorithmIdentifier GetAlgorithmIdentifier() {
        return scheme.ToAlgorithmIdentifier();
    }

    #region IDisposable implementation
    /// <summary>
    /// Releases the key pairs that are owned by the signer.
    /// </summary>
    /// <param name="disposing">Indicates whether the method is called from <see cref="Dispose()"/>.</param>
    protected virtual void Dispose(Boolean disposing) {
        if (!disposing) {
            return;
        }
        // key pairs that were passed by caller are owned by the caller.
        if (_ownsKeyPairs) {
            pubKeyPair?.Dispose();
        }
        // a private key pair that was derived from certificate is always owned by the signer.
        if (privKeyPair is not null && !ReferenceEquals(privKeyPair, pubKeyPair)) {
            privKeyPair.Dispose();
        }
        SignerCertificate = null;
    }
    /// <inheritdoc />
    public void Dispose() {
        Dispose(true);
        GC.SuppressFinalize(this);
    }
    #endregion
}
