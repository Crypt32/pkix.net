#pragma warning disable SYSLIB5006 // experimental PQC APIs are used to cross-check the implementation
using System;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.PKI.Cryptography;

namespace SysadminsLV.PKI.Tests.Cryptography;

[TestClass]
public class CompositeKeyPairTests {
    static readonly Byte[] _data = [1, 2, 3, 4, 5, 6, 7, 8];
    static readonly Byte[] _otherData = [1, 2, 3, 4, 5, 6, 7, 8, 9];

    const String MLDSA44_RSA2048_PSS = "1.3.6.1.5.5.7.6.37";
    const String MLDSA44_RSA2048_PKCS15 = "1.3.6.1.5.5.7.6.38";
    const String MLDSA44_ECDSA_P256 = "1.3.6.1.5.5.7.6.40";
    const String MLDSA65_RSA3072_PSS = "1.3.6.1.5.5.7.6.41";
    const String MLDSA65_RSA3072_PKCS15 = "1.3.6.1.5.5.7.6.42";
    const String MLDSA65_RSA4096_PSS = "1.3.6.1.5.5.7.6.43";
    const String MLDSA65_RSA4096_PKCS15 = "1.3.6.1.5.5.7.6.44";
    const String MLDSA65_ECDSA_P256 = "1.3.6.1.5.5.7.6.45";
    const String MLDSA65_ECDSA_P384 = "1.3.6.1.5.5.7.6.46";
    const String MLDSA65_ECDSA_BP256 = "1.3.6.1.5.5.7.6.47";
    const String MLDSA87_ECDSA_P384 = "1.3.6.1.5.5.7.6.49";
    const String MLDSA87_ECDSA_BP384 = "1.3.6.1.5.5.7.6.50";
    const String MLDSA87_RSA3072_PSS = "1.3.6.1.5.5.7.6.52";
    const String MLDSA87_RSA4096_PSS = "1.3.6.1.5.5.7.6.53";
    const String MLDSA87_ECDSA_P521 = "1.3.6.1.5.5.7.6.54";

    static void requireComposite() {
        if (!CompositeKeyPair.IsSupported) {
            Assert.Inconclusive("ML-DSA is not supported on this platform.");
        }
    }
    static void requireBclComposite(String oid) {
        if (!CompositeKeyPair.IsSupported || !CompositeMLDsa.IsSupported) {
            Assert.Inconclusive("Composite ML-DSA is not supported on this platform.");
        }
        if (!CompositeMLDsa.IsAlgorithmSupported(toBclAlgorithm(oid))) {
            Assert.Inconclusive($"'{oid}' is not supported by the platform implementation.");
        }
    }
    static CompositeKeyPair generate(String oid) {
        try {
            return CompositeKeyPair.Generate(new Oid(oid));
        } catch (PlatformNotSupportedException) {
            Assert.Inconclusive($"Components of '{oid}' are not supported on this platform.");

            throw;
        }
    }
    static PublicKey toPublicKey(Byte[] spki) {
        return PublicKey.CreateFromSubjectPublicKeyInfo(spki, out _);
    }
    static CompositeMLDsaAlgorithm toBclAlgorithm(String oid) {
        return oid switch {
            MLDSA44_RSA2048_PSS => CompositeMLDsaAlgorithm.MLDsa44WithRSA2048Pss,
            MLDSA44_RSA2048_PKCS15 => CompositeMLDsaAlgorithm.MLDsa44WithRSA2048Pkcs15,
            MLDSA44_ECDSA_P256 => CompositeMLDsaAlgorithm.MLDsa44WithECDsaP256,
            MLDSA65_RSA3072_PSS => CompositeMLDsaAlgorithm.MLDsa65WithRSA3072Pss,
            MLDSA65_RSA3072_PKCS15 => CompositeMLDsaAlgorithm.MLDsa65WithRSA3072Pkcs15,
            MLDSA65_RSA4096_PSS => CompositeMLDsaAlgorithm.MLDsa65WithRSA4096Pss,
            MLDSA65_RSA4096_PKCS15 => CompositeMLDsaAlgorithm.MLDsa65WithRSA4096Pkcs15,
            MLDSA65_ECDSA_P256 => CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256,
            MLDSA65_ECDSA_P384 => CompositeMLDsaAlgorithm.MLDsa65WithECDsaP384,
            MLDSA65_ECDSA_BP256 => CompositeMLDsaAlgorithm.MLDsa65WithECDsaBrainpoolP256r1,
            MLDSA87_ECDSA_P384 => CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384,
            MLDSA87_ECDSA_BP384 => CompositeMLDsaAlgorithm.MLDsa87WithECDsaBrainpoolP384r1,
            MLDSA87_RSA3072_PSS => CompositeMLDsaAlgorithm.MLDsa87WithRSA3072Pss,
            MLDSA87_RSA4096_PSS => CompositeMLDsaAlgorithm.MLDsa87WithRSA4096Pss,
            MLDSA87_ECDSA_P521 => CompositeMLDsaAlgorithm.MLDsa87WithECDsaP521,
            _ => throw new ArgumentOutOfRangeException(nameof(oid))
        };
    }
    static CompositeMLDsa generateBcl(String oid) {
        CompositeMLDsaAlgorithm algorithm = toBclAlgorithm(oid);
        if (!CompositeMLDsa.IsAlgorithmSupported(algorithm)) {
            Assert.Inconclusive($"'{oid}' is not supported by the platform implementation.");
        }

        return CompositeMLDsa.GenerateKey(algorithm);
    }

    [TestMethod]
    [DataRow(MLDSA44_RSA2048_PSS)]
    [DataRow(MLDSA44_RSA2048_PKCS15)]
    [DataRow(MLDSA44_ECDSA_P256)]
    [DataRow(MLDSA65_RSA3072_PSS)]
    [DataRow(MLDSA65_RSA3072_PKCS15)]
    [DataRow(MLDSA65_RSA4096_PSS)]
    [DataRow(MLDSA65_RSA4096_PKCS15)]
    [DataRow(MLDSA65_ECDSA_P256)]
    [DataRow(MLDSA65_ECDSA_P384)]
    [DataRow(MLDSA65_ECDSA_BP256)]
    [DataRow(MLDSA87_ECDSA_P384)]
    [DataRow(MLDSA87_ECDSA_BP384)]
    [DataRow(MLDSA87_RSA3072_PSS)]
    [DataRow(MLDSA87_RSA4096_PSS)]
    [DataRow(MLDSA87_ECDSA_P521)]
    public void SignAndVerify(String oid) {
        requireComposite();
        using CompositeKeyPair key = generate(oid);
        Assert.AreEqual(oid, key.Oid.Value);
        Assert.IsFalse(key.PublicOnly);

        SignatureScheme scheme = key.CreateSignatureScheme();
        Assert.IsTrue(scheme.IsComposite);
        Assert.AreEqual(oid, scheme.AlgorithmId.Value);
        Byte[] signature = key.SignData(_data, scheme);
        Assert.IsTrue(key.VerifyData(_data, signature, scheme));
        Assert.IsFalse(key.VerifyData([.. _data, 9], signature, scheme));

        // both component signatures are required
        Byte[] badMlDsa = [.. signature];
        badMlDsa[0] ^= 1;
        Assert.IsFalse(key.VerifyData(_data, badMlDsa, scheme));
        Byte[] badTraditional = [.. signature];
        badTraditional[^1] ^= 1;
        Assert.IsFalse(key.VerifyData(_data, badTraditional, scheme));
        Assert.IsFalse(key.VerifyData(_data, signature.Take(100).ToArray(), scheme));
    }
    [TestMethod]
    [DataRow(MLDSA44_RSA2048_PSS)]
    [DataRow(MLDSA65_ECDSA_P256)]
    [DataRow(MLDSA87_ECDSA_P521)]
    public void PublicKeyRoundTrips(String oid) {
        requireComposite();
        using CompositeKeyPair key = generate(oid);
        Byte[] signature = key.SignData(_data, key.CreateSignatureScheme());
        Byte[] spki = key.ExportSubjectPublicKeyInfo();

        using CompositeKeyPair fromSpki = CompositeKeyPair.FromSubjectPublicKeyInfo(spki);
        Assert.IsTrue(fromSpki.PublicOnly);
        Assert.AreEqual(oid, fromSpki.Oid.Value);
        Assert.AreEqual(key.KeySize, fromSpki.KeySize);
        Assert.IsTrue(fromSpki.VerifyData(_data, signature, fromSpki.CreateSignatureScheme()));
        Assert.ThrowsExactly<InvalidOperationException>(() => fromSpki.SignData(_data, fromSpki.CreateSignatureScheme()));
        Assert.ThrowsExactly<InvalidOperationException>(() => fromSpki.ExportPkcs8PrivateKey());

        PublicKey publicKey = toPublicKey(spki);
        using CompositeKeyPair fromPublicKey = CompositeKeyPair.FromPublicKey(publicKey);
        Assert.IsTrue(fromPublicKey.VerifyData(_data, signature, fromPublicKey.CreateSignatureScheme()));
        using AsymmetricKeyPair mapped = publicKey.GetAsymmetricKeyPair();
        Assert.IsInstanceOfType<CompositeKeyPair>(mapped);
        CollectionAssert.AreEqual(key.ExportRawPublicKey(), fromPublicKey.ExportRawPublicKey());
    }
    [TestMethod]
    [DataRow(MLDSA44_RSA2048_PKCS15)]
    [DataRow(MLDSA65_ECDSA_P384)]
    [DataRow(MLDSA87_ECDSA_P521)]
    public void PrivateKeyRoundTrips(String oid) {
        requireComposite();
        using CompositeKeyPair key = generate(oid);
        Byte[] pkcs8 = key.ExportPkcs8PrivateKey();

        using CompositeKeyPair imported = CompositeKeyPair.FromPkcs8PrivateKey(pkcs8);
        Assert.IsFalse(imported.PublicOnly);
        Assert.AreEqual(oid, imported.Oid.Value);
        CollectionAssert.AreEqual(key.ExportRawPublicKey(), imported.ExportRawPublicKey());
        Byte[] signature = imported.SignData(_data, imported.CreateSignatureScheme());
        Assert.IsTrue(key.VerifyData(_data, signature, key.CreateSignatureScheme()));
    }
    [TestMethod]
    public void SignatureEncodingRoundTrips() {
        requireComposite();
        using CompositeKeyPair ecdsa = generate(MLDSA65_ECDSA_P256);
        Byte[] raw = ecdsa.SignData(_data, ecdsa.CreateSignatureScheme());
        Byte[] encoded = ecdsa.EncodeSignature(raw);
        // ECDSA component is stored as DER SEQUENCE, ML-DSA-65 signature goes first
        Assert.AreEqual(0x30, encoded[3309]);
        CollectionAssert.AreEqual(raw, ecdsa.DecodeSignature(encoded));

        using CompositeKeyPair rsa = generate(MLDSA44_RSA2048_PSS);
        Byte[] rsaRaw = rsa.SignData(_data, rsa.CreateSignatureScheme());
        // 2420 bytes ML-DSA-44 signature and 256 bytes RSA signature, stored as is
        Assert.AreEqual(2420 + 256, rsaRaw.Length);
        CollectionAssert.AreEqual(rsaRaw, rsa.EncodeSignature(rsaRaw));
    }
    [TestMethod]
    public void KeySizeIsLengthOfCompositePublicKey() {
        requireComposite();
        using CompositeKeyPair key = generate(MLDSA65_ECDSA_P256);
        // ML-DSA-65 public key and uncompressed P-256 point
        Assert.AreEqual((1952 + 65) * 8, key.KeySize);
        Assert.AreEqual(1952 + 65, key.ExportRawPublicKey().Length);
    }
    [TestMethod]
    public void RejectsUnsupportedOperations() {
        requireComposite();
        using CompositeKeyPair key = generate(MLDSA65_ECDSA_P256);

        Assert.ThrowsExactly<NotSupportedException>(() => key.CreateSignatureScheme(null, true));
        Assert.ThrowsExactly<NotSupportedException>(() => key.SignHash(new Byte[64], key.CreateSignatureScheme()));
        Assert.ThrowsExactly<NotSupportedException>(() => key.VerifyHash(new Byte[64], new Byte[10], key.CreateSignatureScheme()));
        // scheme of another composite algorithm, ML-DSA or classic algorithm
        Assert.ThrowsExactly<NotSupportedException>(() => key.SignData(_data, SignatureScheme.CreateFromOid(new Oid(MLDSA65_ECDSA_P384))));
        Assert.ThrowsExactly<NotSupportedException>(() => key.SignData(_data, SignatureScheme.CreateFromOid(new Oid(AlgorithmOid.ML_DSA_65))));
        Assert.ThrowsExactly<NotSupportedException>(() => key.SignData(_data, SignatureScheme.CreateClassic(new Oid(AlgorithmOid.ECC), new Oid(AlgorithmOid.SHA256))));
    }
    [TestMethod]
    public void RejectsForeignAlgorithms() {
        Assert.ThrowsExactly<ArgumentNullException>(() => CompositeKeyPair.Generate(null!));
        Assert.ThrowsExactly<ArgumentException>(() => CompositeKeyPair.Generate(new Oid(AlgorithmOid.ML_DSA_65)));
        Assert.ThrowsExactly<ArgumentException>(() => CompositeKeyPair.Generate(new Oid(AlgorithmOid.RSA)));
        Assert.ThrowsExactly<ArgumentNullException>(() => CompositeKeyPair.FromPublicKey(null!));
        Assert.ThrowsExactly<ArgumentNullException>(() => CompositeKeyPair.FromPkcs8PrivateKey(null!));
    }
    [TestMethod]
    public void FromRawDataHandlesAbsentAlgorithmParameters() {
        requireComposite();
        using CompositeKeyPair key = generate(MLDSA65_ECDSA_P256);

        PublicKey publicKey = PublicKeyExtensions.FromRawData(key.ExportSubjectPublicKeyInfo());
        Assert.AreEqual(MLDSA65_ECDSA_P256, publicKey.Oid.Value);
        Assert.AreEqual(0, publicKey.EncodedParameters.RawData.Length);
        CollectionAssert.AreEqual(key.ExportRawPublicKey(), publicKey.EncodedKeyValue.RawData);
    }
    [TestMethod]
    public void CryptSignerSignsAndVerifiesWithCompositeKey() {
        requireComposite();
        using CompositeKeyPair key = generate(MLDSA65_ECDSA_P256);
        using CryptSigner signer = CryptSigner.CreateSigner(key);
        Assert.AreEqual(MLDSA65_ECDSA_P256, signer.PublicKeyAlgorithm.Value);
        Assert.AreEqual(MLDSA65_ECDSA_P256, signer.SignatureAlgorithm.Value);
        // the pre-hash algorithm of the composite algorithm
        Assert.AreEqual(AlgorithmOid.SHA512, signer.HashingAlgorithm!.Value);
        Byte[] signature = signer.SignData(_data);
        Assert.IsTrue(signer.VerifyData(_data, signature));

        using ICryptVerifier verifier = CryptSigner.CreateVerifier(toPublicKey(key.ExportSubjectPublicKeyInfo()));
        Assert.IsTrue(verifier.VerifyData(_data, signature));
        Assert.IsFalse(verifier.VerifyData([.. _data, 9], signature));
    }

    // cross-check with the platform implementation of the same draft
    [TestMethod]
    [DataRow(MLDSA44_RSA2048_PSS)]
    [DataRow(MLDSA44_RSA2048_PKCS15)]
    [DataRow(MLDSA44_ECDSA_P256)]
    [DataRow(MLDSA65_RSA3072_PSS)]
    [DataRow(MLDSA65_RSA4096_PKCS15)]
    [DataRow(MLDSA65_ECDSA_P256)]
    [DataRow(MLDSA65_ECDSA_P384)]
    [DataRow(MLDSA65_ECDSA_BP256)]
    [DataRow(MLDSA87_ECDSA_P384)]
    [DataRow(MLDSA87_ECDSA_BP384)]
    [DataRow(MLDSA87_RSA3072_PSS)]
    [DataRow(MLDSA87_RSA4096_PSS)]
    [DataRow(MLDSA87_ECDSA_P521)]
    public void PlatformSignatureIsVerifiedByLibrary(String oid) {
        requireBclComposite(oid);
        using CompositeMLDsa platform = generateBcl(oid);
        Byte[] signature = platform.SignData(_data);

        using CompositeKeyPair publicKey = CompositeKeyPair.FromRawPublicKey(new Oid(oid), platform.ExportCompositeMLDsaPublicKey());
        SignatureScheme scheme = publicKey.CreateSignatureScheme();
        Assert.IsTrue(publicKey.VerifyData(_data, publicKey.DecodeSignature(signature), scheme));
        Assert.IsFalse(publicKey.VerifyData([.. _data, 9], publicKey.DecodeSignature(signature), scheme));
    }
    [TestMethod]
    [DataRow(MLDSA44_RSA2048_PSS)]
    [DataRow(MLDSA44_RSA2048_PKCS15)]
    [DataRow(MLDSA44_ECDSA_P256)]
    [DataRow(MLDSA65_RSA3072_PSS)]
    [DataRow(MLDSA65_RSA4096_PKCS15)]
    [DataRow(MLDSA65_ECDSA_P256)]
    [DataRow(MLDSA65_ECDSA_P384)]
    [DataRow(MLDSA65_ECDSA_BP256)]
    [DataRow(MLDSA87_ECDSA_P384)]
    [DataRow(MLDSA87_ECDSA_BP384)]
    [DataRow(MLDSA87_RSA3072_PSS)]
    [DataRow(MLDSA87_RSA4096_PSS)]
    [DataRow(MLDSA87_ECDSA_P521)]
    public void LibrarySignatureIsVerifiedByPlatform(String oid) {
        requireBclComposite(oid);
        using CompositeKeyPair key = generate(oid);
        Byte[] signature = key.EncodeSignature(key.SignData(_data, key.CreateSignatureScheme()));

        using CompositeMLDsa platform = CompositeMLDsa.ImportCompositeMLDsaPublicKey(toBclAlgorithm(oid), key.ExportRawPublicKey());
        Assert.IsTrue(platform.VerifyData(_data, signature));
        Assert.IsFalse(platform.VerifyData(_otherData, signature));
    }
    [TestMethod]
    [DataRow(MLDSA44_RSA2048_PSS)]
    [DataRow(MLDSA65_ECDSA_P256)]
    [DataRow(MLDSA87_ECDSA_P521)]
    public void KeyFormatsAreInterchangeableWithPlatform(String oid) {
        requireBclComposite(oid);
        using CompositeMLDsa platform = generateBcl(oid);

        // platform to library
        using CompositeKeyPair fromSpki = CompositeKeyPair.FromSubjectPublicKeyInfo(platform.ExportSubjectPublicKeyInfo());
        CollectionAssert.AreEqual(platform.ExportCompositeMLDsaPublicKey(), fromSpki.ExportRawPublicKey());
        using CompositeKeyPair fromPkcs8 = CompositeKeyPair.FromPkcs8PrivateKey(platform.ExportPkcs8PrivateKey());
        CollectionAssert.AreEqual(platform.ExportCompositeMLDsaPublicKey(), fromPkcs8.ExportRawPublicKey());
        Byte[] signature = fromPkcs8.EncodeSignature(fromPkcs8.SignData(_data, fromPkcs8.CreateSignatureScheme()));
        Assert.IsTrue(platform.VerifyData(_data, signature));

        // library to platform
        using CompositeKeyPair key = generate(oid);
        using CompositeMLDsa importedPublic = CompositeMLDsa.ImportSubjectPublicKeyInfo(key.ExportSubjectPublicKeyInfo());
        CollectionAssert.AreEqual(key.ExportRawPublicKey(), importedPublic.ExportCompositeMLDsaPublicKey());
        using CompositeMLDsa importedPrivate = CompositeMLDsa.ImportPkcs8PrivateKey(key.ExportPkcs8PrivateKey());
        Byte[] platformSignature = importedPrivate.SignData(_data);
        Assert.IsTrue(key.VerifyData(_data, key.DecodeSignature(platformSignature), key.CreateSignatureScheme()));
    }
}
