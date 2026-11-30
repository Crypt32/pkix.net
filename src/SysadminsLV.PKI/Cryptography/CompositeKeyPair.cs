#nullable enable
using System;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;

namespace SysadminsLV.PKI.Cryptography;

/// <summary>
/// Represents a composite ML-DSA key pair (<see href="https://www.rfc-editor.org/rfc/rfc10073.html">RFC 10073</see>),
/// for example <strong>MLDSA65-ECDSA-P256-SHA512</strong>: an ML-DSA key and a traditional (RSA or ECDSA) key that are
/// used together. Either, a public key only, or a public and private key.
/// </summary>
/// <remarks>
/// <para>
/// The composite algorithm is identified by a single object identifier, which also defines both components.
/// Both components sign the same message representative <strong>M'</strong>
/// (see <see cref="CompositeSignatureSchemeParams.CreateMessageRepresentative"/>), the ML-DSA component uses the algorithm
/// label as the context string. A signature is valid only if both component signatures are valid.
/// </para>
/// <para>
/// Pre-computed hashes are not supported (<see cref="AsymmetricKeyPair.SignHash(Byte[], SignatureScheme)"/> and
/// <see cref="AsymmetricKeyPair.VerifyHash(Byte[], Byte[], SignatureScheme)"/> throw <see cref="NotSupportedException"/>).
/// The context string of the composite signature is empty, as required by X.509. Variants with Ed25519 and Ed448 are not supported.
/// </para>
/// <para>
/// The ML-DSA component is provided by the platform and is not available everywhere. Check <see cref="IsSupported"/> before use.
/// </para>
/// </remarks>
public sealed class CompositeKeyPair : AsymmetricKeyPair {
    const Int32 SEED_SIZE = 32;

    readonly CompositeSignatureSchemeParams _parameters;
    readonly MLDsaKeyPair _mlDsa;
    readonly AsymmetricKeyPair _traditional;
    readonly ECDsa? _ecdsa;
    readonly RSA? _rsa;

    CompositeKeyPair(Oid algorithm, CompositeSignatureSchemeParams parameters, MLDsaKeyPair mlDsa, AsymmetricKeyPair traditional)
        : base(algorithm, mlDsa.PublicOnly) {
        _parameters = parameters;
        _mlDsa = mlDsa;
        _traditional = traditional;
#pragma warning disable CS0618 // the key pair is created here, and the implementation object is needed to export the key
        AsymmetricAlgorithm component = traditional.GetAsymmetricKey();
#pragma warning restore CS0618
        _ecdsa = component as ECDsa;
        _rsa = component as RSA;
    }

    /// <summary>
    /// Gets the value that indicates whether the ML-DSA component is supported on the current platform.
    /// </summary>
    public static Boolean IsSupported => MLDsaKeyPair.IsSupported;

    /// <summary>
    /// Gets the public key length, in bits. Composite keys don't have a modulus-like key size, the length of the
    /// composite public key (ML-DSA key followed by the traditional key) is the closest equivalent.
    /// </summary>
    public override Int32 KeySize => ExportRawPublicKey().Length * 8;
    /// <summary>
    /// Gets the scheme information of the algorithm: both components, pre-hash algorithm and label.
    /// </summary>
    public CompositeSignatureSchemeParams Parameters => _parameters;

    static CompositeSignatureSchemeParams getParameters(Oid algorithm) {
        if (algorithm is null) {
            throw new ArgumentNullException(nameof(algorithm));
        }

        return SignatureSchemeRegistry.FindComposite(algorithm.Value!)
               ?? throw new ArgumentException($"The algorithm '{algorithm.Format(true)}' is not a composite ML-DSA algorithm.", nameof(algorithm));
    }
    static Int32 getMLDsaPublicKeySize(CompositeSignatureSchemeParams parameters) {
        return parameters.MLDsaAlgorithm.Value switch {
            AlgorithmOid.ML_DSA_44 => 1312,
            AlgorithmOid.ML_DSA_65 => 1952,
            AlgorithmOid.ML_DSA_87 => 2592,
            _                      => throw new NotSupportedException($"ML-DSA algorithm '{parameters.MLDsaAlgorithm.Value}' is not supported.")
        };
    }
    static Int32 getMLDsaSignatureSize(CompositeSignatureSchemeParams parameters) {
        return parameters.MLDsaAlgorithm.Value switch {
            AlgorithmOid.ML_DSA_44 => 2420,
            AlgorithmOid.ML_DSA_65 => 3309,
            AlgorithmOid.ML_DSA_87 => 4627,
            _                      => throw new NotSupportedException($"ML-DSA algorithm '{parameters.MLDsaAlgorithm.Value}' is not supported.")
        };
    }
    // component keys can be released only if the composite key was not created
    static CompositeKeyPair create(Oid algorithm, CompositeSignatureSchemeParams parameters, MLDsaKeyPair mlDsa, AsymmetricKeyPair traditional) {
        try {
            return new CompositeKeyPair(new Oid(algorithm.Value!), parameters, mlDsa, traditional);
        } catch {
            mlDsa.Dispose();
            traditional.Dispose();

            throw;
        }
    }

    /// <summary>
    /// Generates a new composite key pair.
    /// </summary>
    /// <param name="algorithm">Composite algorithm identifier, for example <strong>id-MLDSA65-ECDSA-P256-SHA512</strong>.</param>
    /// <exception cref="ArgumentNullException"><strong>algorithm</strong> is null.</exception>
    /// <exception cref="ArgumentException"><strong>algorithm</strong> is not a composite ML-DSA algorithm.</exception>
    /// <exception cref="PlatformNotSupportedException">
    /// ML-DSA, or the curve of the traditional component, is not supported on the current platform.
    /// </exception>
    /// <returns>Key pair that contains a private key.</returns>
    public static CompositeKeyPair Generate(Oid algorithm) {
        CompositeSignatureSchemeParams parameters = getParameters(algorithm);
        MLDsaKeyPair mlDsa = MLDsaKeyPair.Generate(parameters.MLDsaAlgorithm);
        AsymmetricKeyPair traditional;
        try {
            traditional = generateTraditional(parameters);
        } catch {
            mlDsa.Dispose();

            throw;
        }

        return create(algorithm, parameters, mlDsa, traditional);
    }
    static AsymmetricKeyPair generateTraditional(CompositeSignatureSchemeParams parameters) {
        if (parameters.TraditionalCurve is not null) {
            return new ECDsaPrivateKey(ECDsa.Create(ECCurve.CreateFromOid(parameters.TraditionalCurve)));
        }

        // RSA.Create(Int32) is not available in .NET Standard 2.0
        RSA rsa = RSA.Create();
        rsa.KeySize = parameters.TraditionalRsaKeySize;

        return new RsaPrivateKey(rsa);
    }
    /// <summary>
    /// Creates a public-only key pair from a public key object.
    /// </summary>
    /// <param name="publicKey">A public key that represents a composite ML-DSA public key.</param>
    /// <exception cref="ArgumentNullException"><strong>publicKey</strong> is null.</exception>
    /// <exception cref="ArgumentException">The public key is not a composite ML-DSA key.</exception>
    /// <exception cref="CryptographicException">The public key value is not valid for the algorithm.</exception>
    /// <exception cref="PlatformNotSupportedException">ML-DSA is not supported on the current platform.</exception>
    /// <returns>Key pair that contains a public key only.</returns>
    public static CompositeKeyPair FromPublicKey(PublicKey publicKey) {
        if (publicKey is null) {
            throw new ArgumentNullException(nameof(publicKey));
        }

        return FromRawPublicKey(publicKey.Oid, publicKey.EncodedKeyValue.RawData);
    }
    /// <summary>
    /// Creates a public-only key pair from an ASN.1-encoded <strong>SubjectPublicKeyInfo</strong>.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded <strong>SubjectPublicKeyInfo</strong>.</param>
    /// <exception cref="ArgumentNullException"><strong>rawData</strong> is null.</exception>
    /// <exception cref="ArgumentException">The key is not a composite ML-DSA key.</exception>
    /// <exception cref="CryptographicException">The data is not a valid composite <strong>SubjectPublicKeyInfo</strong>.</exception>
    /// <exception cref="PlatformNotSupportedException">ML-DSA is not supported on the current platform.</exception>
    /// <returns>Key pair that contains a public key only.</returns>
    public static CompositeKeyPair FromSubjectPublicKeyInfo(Byte[] rawData) {
        if (rawData is null) {
            throw new ArgumentNullException(nameof(rawData));
        }

        return FromPublicKey(PublicKeyExtensions.FromRawData(rawData));
    }
    /// <summary>
    /// Creates a public-only key pair from a raw composite public key: ML-DSA public key followed by the traditional public key.
    /// </summary>
    /// <param name="algorithm">Composite algorithm identifier.</param>
    /// <param name="rawPublicKey">Public key value, as stored in the <strong>subjectPublicKey</strong> field.</param>
    /// <exception cref="ArgumentNullException"><strong>algorithm</strong> or <strong>rawPublicKey</strong> is null.</exception>
    /// <exception cref="ArgumentException"><strong>algorithm</strong> is not a composite ML-DSA algorithm.</exception>
    /// <exception cref="CryptographicException">The public key value is not valid for the algorithm.</exception>
    /// <returns>Key pair that contains a public key only.</returns>
    public static CompositeKeyPair FromRawPublicKey(Oid algorithm, Byte[] rawPublicKey) {
        if (rawPublicKey is null) {
            throw new ArgumentNullException(nameof(rawPublicKey));
        }
        CompositeSignatureSchemeParams parameters = getParameters(algorithm);
        Int32 mlDsaSize = getMLDsaPublicKeySize(parameters);
        if (rawPublicKey.Length <= mlDsaSize) {
            throw new CryptographicException("The composite public key is too short.");
        }
        MLDsaKeyPair mlDsa = MLDsaKeyPair.FromRawPublicKey(parameters.MLDsaAlgorithm, [.. rawPublicKey.Take(mlDsaSize)]);
        AsymmetricKeyPair traditional;
        try {
            traditional = importTraditionalPublicKey(parameters, [.. rawPublicKey.Skip(mlDsaSize)]);
        } catch {
            mlDsa.Dispose();

            throw;
        }

        return create(algorithm, parameters, mlDsa, traditional);
    }
    static AsymmetricKeyPair importTraditionalPublicKey(CompositeSignatureSchemeParams parameters, Byte[] rawKey) {
        if (parameters.TraditionalCurve is not null) {
            // uncompressed point: 0x04 || X || Y
            if (rawKey.Length < 3 || rawKey[0] != 4 || (rawKey.Length - 1) % 2 != 0) {
                throw new CryptographicException("The ECDSA public key is not an uncompressed point.");
            }
            Int32 size = (rawKey.Length - 1) / 2;
            var ecParameters = new ECParameters {
                Curve = ECCurve.CreateFromOid(parameters.TraditionalCurve),
                Q = new ECPoint {
                    X = [.. rawKey.Skip(1).Take(size)],
                    Y = [.. rawKey.Skip(1 + size)]
                }
            };

            return new ECDsaPublicKey(ECDsa.Create(ecParameters));
        }
        // RSAPublicKey
        var asn = new Asn1Reader(rawKey);
        asn.MoveNextAndExpectTags(Asn1Type.INTEGER);
        Byte[] modulus = DecodePositiveInteger(asn.GetPayload());
        asn.MoveNextSiblingAndExpectTags(Asn1Type.INTEGER);
        Byte[] exponent = DecodePositiveInteger(asn.GetPayload());
        RSA rsa = RSA.Create();
        try {
            rsa.ImportParameters(new RSAParameters { Modulus = modulus, Exponent = exponent });
            ensureRsaKeySize(parameters, rsa);
        } catch {
            rsa.Dispose();

            throw;
        }

        return new RsaPublicKey(rsa);
    }
    static void ensureRsaKeySize(CompositeSignatureSchemeParams parameters, RSA rsa) {
        if (rsa.KeySize != parameters.TraditionalRsaKeySize) {
            throw new CryptographicException($"The algorithm requires {parameters.TraditionalRsaKeySize}-bit RSA key.");
        }
    }
    /// <summary>
    /// Creates a key pair from an ASN.1-encoded unencrypted <strong>PrivateKeyInfo</strong> (PKCS#8).
    /// </summary>
    /// <param name="rawData">ASN.1-encoded <strong>PrivateKeyInfo</strong>.</param>
    /// <exception cref="ArgumentNullException"><strong>rawData</strong> is null.</exception>
    /// <exception cref="ArgumentException">The key is not a composite ML-DSA key.</exception>
    /// <exception cref="CryptographicException">The data is not a valid composite <strong>PrivateKeyInfo</strong>.</exception>
    /// <exception cref="PlatformNotSupportedException">ML-DSA is not supported on the current platform.</exception>
    /// <returns>Key pair that contains a private key.</returns>
    public static CompositeKeyPair FromPkcs8PrivateKey(Byte[] rawData) {
        if (rawData is null) {
            throw new ArgumentNullException(nameof(rawData));
        }
        var asn = new Asn1Reader(rawData);
        // version
        asn.MoveNextAndExpectTags(Asn1Type.INTEGER);
        // algorithm
        asn.MoveNextAndExpectTags(0x30);
        Int32 offset = asn.Offset;
        asn.MoveNextAndExpectTags(Asn1Type.OBJECT_IDENTIFIER);
        Oid algorithm = ((Asn1ObjectIdentifier)asn.GetTagObject()).Value;
        asn.Seek(offset);
        asn.MoveNextSiblingAndExpectTags(Asn1Type.OCTET_STRING);

        return FromRawPrivateKey(algorithm, asn.GetPayload());
    }
    /// <summary>
    /// Creates a key pair from a raw composite private key: ML-DSA seed (32 bytes) followed by the traditional private key.
    /// </summary>
    /// <param name="algorithm">Composite algorithm identifier.</param>
    /// <param name="rawPrivateKey">
    /// Private key value, as stored in the <strong>privateKey</strong> field of <strong>PrivateKeyInfo</strong>. The traditional
    /// private key is <strong>ECPrivateKey</strong> (RFC 5915) or <strong>RSAPrivateKey</strong> (PKCS#1).
    /// </param>
    /// <exception cref="ArgumentNullException"><strong>algorithm</strong> or <strong>rawPrivateKey</strong> is null.</exception>
    /// <exception cref="ArgumentException"><strong>algorithm</strong> is not a composite ML-DSA algorithm.</exception>
    /// <exception cref="CryptographicException">The private key value is not valid for the algorithm.</exception>
    /// <returns>Key pair that contains a private key.</returns>
    public static CompositeKeyPair FromRawPrivateKey(Oid algorithm, Byte[] rawPrivateKey) {
        if (rawPrivateKey is null) {
            throw new ArgumentNullException(nameof(rawPrivateKey));
        }
        CompositeSignatureSchemeParams parameters = getParameters(algorithm);
        if (rawPrivateKey.Length <= SEED_SIZE) {
            throw new CryptographicException("The composite private key is too short.");
        }
        MLDsaKeyPair mlDsa = MLDsaKeyPair.FromPrivateSeed(parameters.MLDsaAlgorithm, [.. rawPrivateKey.Take(SEED_SIZE)]);
        AsymmetricKeyPair traditional;
        try {
            traditional = importTraditionalPrivateKey(parameters, [.. rawPrivateKey.Skip(SEED_SIZE)]);
        } catch {
            mlDsa.Dispose();

            throw;
        }

        return create(algorithm, parameters, mlDsa, traditional);
    }
    static AsymmetricKeyPair importTraditionalPrivateKey(CompositeSignatureSchemeParams parameters, Byte[] rawKey) {
        if (parameters.TraditionalCurve is not null) {
            var asn = new Asn1Reader(rawKey);
            // ECPrivateKey: version, privateKey, [0] parameters (omitted), [1] publicKey (optional)
            asn.MoveNextAndExpectTags(Asn1Type.INTEGER);
            asn.MoveNextSiblingAndExpectTags(Asn1Type.OCTET_STRING);
            var ecParameters = new ECParameters {
                Curve = ECCurve.CreateFromOid(parameters.TraditionalCurve),
                D = asn.GetPayload()
            };
            while (asn.MoveNextSibling()) {
                if (asn.Tag != 0xa1) {
                    continue;
                }
                // uncompressed point in BIT STRING
                Byte[] point = [.. new Asn1Reader(asn.GetPayload()).GetPayload().Skip(1)];
                Int32 size = (point.Length - 1) / 2;
                ecParameters.Q = new ECPoint {
                    X = [.. point.Skip(1).Take(size)],
                    Y = [.. point.Skip(1 + size)]
                };
            }

            return new ECDsaPrivateKey(ECDsa.Create(ecParameters));
        }
        var rsaKey = new RsaPrivateKey(rawKey);
        try {
            if (rsaKey.KeySize != parameters.TraditionalRsaKeySize) {
                throw new CryptographicException($"The algorithm requires {parameters.TraditionalRsaKeySize}-bit RSA key.");
            }
        } catch {
            rsaKey.Dispose();

            throw;
        }

        return rsaKey;
    }

    /// <summary>
    /// Exports the raw composite public key: ML-DSA public key followed by the traditional public key (uncompressed
    /// point for ECDSA, <strong>RSAPublicKey</strong> for RSA).
    /// </summary>
    public Byte[] ExportRawPublicKey() {
        return [.. _mlDsa.ExportRawPublicKey(), .. exportTraditionalPublicKey()];
    }
    /// <summary>
    /// Exports the public key as an ASN.1-encoded <strong>SubjectPublicKeyInfo</strong>.
    /// </summary>
    public Byte[] ExportSubjectPublicKeyInfo() {
        return Asn1Builder.Create()
            .AddSequence(x => x.AddObjectIdentifier(Oid))
            .AddBitString(ExportRawPublicKey(), 0)
            .GetEncoded();
    }
    /// <summary>
    /// Exports the raw composite private key: ML-DSA seed followed by the traditional private key
    /// (<strong>ECPrivateKey</strong> for ECDSA, <strong>RSAPrivateKey</strong> for RSA).
    /// </summary>
    /// <exception cref="InvalidOperationException">The key pair contains only public key.</exception>
    /// <exception cref="CryptographicException">A component is not exportable, or the ML-DSA key doesn't have a seed.</exception>
    public Byte[] ExportRawPrivateKey() {
        if (PublicOnly) {
            throw new InvalidOperationException("The key pair doesn't contain a private key.");
        }

        return [.. _mlDsa.ExportPrivateSeed(), .. exportTraditionalPrivateKey()];
    }
    /// <summary>
    /// Exports the private key as an ASN.1-encoded unencrypted <strong>PrivateKeyInfo</strong> (PKCS#8).
    /// </summary>
    /// <exception cref="InvalidOperationException">The key pair contains only public key.</exception>
    /// <exception cref="CryptographicException">A component is not exportable, or the ML-DSA key doesn't have a seed.</exception>
    public Byte[] ExportPkcs8PrivateKey() {
        Byte[] rawKey = ExportRawPrivateKey();

        return Asn1Builder.Create()
            .AddInteger(0)
            .AddSequence(x => x.AddObjectIdentifier(Oid))
            .AddOctetString(rawKey)
            .GetEncoded();
    }
    Byte[] exportTraditionalPublicKey() {
        if (_ecdsa is not null) {
            ECPoint q = _ecdsa.ExportParameters(false).Q;

            return [4, .. q.X!, .. q.Y!];
        }
        RSAParameters rsaParameters = _rsa!.ExportParameters(false);

        return Asn1Builder.Create()
            .AddSequence(x => x.AddDerData(EncodePositiveInteger(rsaParameters.Modulus!))
                             .AddDerData(EncodePositiveInteger(rsaParameters.Exponent!)))
            .GetRawData();
    }
    Byte[] exportTraditionalPrivateKey() {
        if (_ecdsa is not null) {
            ECParameters ecParameters = _ecdsa.ExportParameters(true);

            // RFC 10073 §4: ECPrivateKey (RFC 5915) with the named curve and without the publicKey field
            return Asn1Builder.Create()
                .AddSequence(x => x.AddInteger(1)
                                 .AddOctetString(ecParameters.D!)
                                 .AddExplicit(0, y => y.AddObjectIdentifier(_parameters.TraditionalCurve!)))
                .GetRawData();
        }

        return ((RsaPrivateKey)_traditional).Export(KeyPkcsFormat.Pkcs1);
    }

    /// <inheritdoc cref="AsymmetricKeyPair.CreateSignatureScheme" />
    /// <remarks>The scheme is fully defined by the composite algorithm, <strong>hashAlgorithm</strong> is ignored.</remarks>
    /// <exception cref="NotSupportedException"><strong>alternate</strong> is true, because composite algorithms have no alternate format.</exception>
    protected override SignatureScheme CreateSignatureSchemeCore(Oid? hashAlgorithm, Boolean alternate) {
        if (alternate) {
            throw new NotSupportedException("Composite ML-DSA keys don't have alternate signature format.");
        }

        return SignatureScheme.CreateFromOid(Oid);
    }
    /// <inheritdoc />
    protected override Byte[] SignDataCore(Byte[] data, SignatureScheme scheme) {
        Byte[] representative = _parameters.CreateMessageRepresentative(data);
        Byte[] mlDsaSignature = _mlDsa.SignWithContext(representative, getLabel());
        Byte[] traditionalSignature = _traditional.SignData(representative, _parameters.TraditionalScheme);

        return [.. mlDsaSignature, .. traditionalSignature];
    }
    /// <inheritdoc />
    protected override Boolean VerifyDataCore(Byte[] data, Byte[] signature, SignatureScheme scheme) {
        Int32 mlDsaSize = getMLDsaSignatureSize(_parameters);
        if (signature.Length <= mlDsaSize) {
            return false;
        }
        Byte[] representative = _parameters.CreateMessageRepresentative(data);

        return _mlDsa.VerifyWithContext(representative, [.. signature.Take(mlDsaSize)], getLabel())
               && _traditional.VerifyData(representative, [.. signature.Skip(mlDsaSize)], _parameters.TraditionalScheme);
    }
    Byte[] getLabel() {
        return System.Text.Encoding.ASCII.GetBytes(_parameters.Label);
    }
    /// <inheritdoc />
    /// <remarks>
    /// The raw signature is the ML-DSA signature followed by the raw traditional signature. The encoded signature is
    /// the ML-DSA signature followed by the traditional signature in its stored form (DER <strong>SEQUENCE</strong> for ECDSA).
    /// </remarks>
    public override Byte[] EncodeSignature(Byte[] rawSignature) {
        Int32 mlDsaSize = getMLDsaSignatureSize(_parameters);
        if (rawSignature.Length <= mlDsaSize) {
            throw new ArgumentException("The signature is too short.", nameof(rawSignature));
        }

        return [.. rawSignature.Take(mlDsaSize), .. _traditional.EncodeSignature([.. rawSignature.Skip(mlDsaSize)])];
    }
    /// <inheritdoc />
    public override Byte[] DecodeSignature(Byte[] encodedSignature) {
        Int32 mlDsaSize = getMLDsaSignatureSize(_parameters);
        if (encodedSignature.Length <= mlDsaSize) {
            throw new CryptographicException("The signature is too short.");
        }

        return [.. encodedSignature.Take(mlDsaSize), .. _traditional.DecodeSignature([.. encodedSignature.Skip(mlDsaSize)])];
    }
    /// <inheritdoc />
    public override void Dispose() {
        _mlDsa.Dispose();
        _traditional.Dispose();
    }
}
