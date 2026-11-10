using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.PKI.Cryptography;

namespace SysadminsLV.PKI.Tests.Cryptography;

[TestClass]
public class PqcKeyPairTests {
    static readonly Byte[] _data = [1, 2, 3, 4, 5, 6, 7, 8];

    static void requireMLDsa() {
        if (!MLDsaKeyPair.IsSupported) {
            Assert.Inconclusive("ML-DSA is not supported on this platform.");
        }
    }
    static void requireSlhDsa() {
        if (!SlhDsaKeyPair.IsSupported) {
            Assert.Inconclusive("SLH-DSA is not supported on this platform.");
        }
    }
    static PublicKey toPublicKey(Byte[] spki) {
        return PublicKey.CreateFromSubjectPublicKeyInfo(spki, out _);
    }

    // ML-DSA parameter set, public key size (bytes), signature size (bytes)
    [TestMethod]
    [DataRow(AlgorithmOid.ML_DSA_44, 1312, 2420)]
    [DataRow(AlgorithmOid.ML_DSA_65, 1952, 3309)]
    [DataRow(AlgorithmOid.ML_DSA_87, 2592, 4627)]
    public void MLDsaSignAndVerify(String oid, Int32 publicKeySize, Int32 signatureSize) {
        requireMLDsa();
        using MLDsaKeyPair key = MLDsaKeyPair.Generate(new Oid(oid));
        Assert.AreEqual(oid, key.Oid.Value);
        Assert.IsFalse(key.PublicOnly);
        Assert.AreEqual(publicKeySize * 8, key.KeySize);

        SignatureScheme scheme = key.CreateSignatureScheme();
        Assert.AreEqual(oid, scheme.AlgorithmId.Value);
        Assert.AreEqual(oid, scheme.KeyAlgorithm?.Value);
        Assert.IsNull(scheme.Parameters);

        Byte[] signature = key.SignData(_data, scheme);
        Assert.HasCount(signatureSize, signature);
        Assert.IsTrue(key.VerifyData(_data, signature, scheme));
        // wrong data
        Assert.IsFalse(key.VerifyData([.. _data, 9], signature, scheme));
        // tampered signature
        Byte[] tampered = [.. signature];
        tampered[0] ^= 0xff;
        Assert.IsFalse(key.VerifyData(_data, tampered, scheme));
    }
    [TestMethod]
    public void MLDsaSignatureIsStoredAsIs() {
        requireMLDsa();
        using MLDsaKeyPair key = MLDsaKeyPair.Generate(new Oid(AlgorithmOid.ML_DSA_44));
        Byte[] signature = key.SignData(_data, key.CreateSignatureScheme());

        CollectionAssert.AreEqual(signature, key.EncodeSignature(signature));
        CollectionAssert.AreEqual(signature, key.DecodeSignature(signature));
    }
    [TestMethod]
    public void MLDsaPublicKeyRoundTrips() {
        requireMLDsa();
        using MLDsaKeyPair key = MLDsaKeyPair.Generate(new Oid(AlgorithmOid.ML_DSA_65));
        SignatureScheme scheme = key.CreateSignatureScheme();
        Byte[] signature = key.SignData(_data, scheme);
        Byte[] spki = key.ExportSubjectPublicKeyInfo();

        // from SubjectPublicKeyInfo
        using (MLDsaKeyPair pub = MLDsaKeyPair.FromSubjectPublicKeyInfo(spki)) {
            Assert.IsTrue(pub.PublicOnly);
            Assert.AreEqual(AlgorithmOid.ML_DSA_65, pub.Oid.Value);
            Assert.IsTrue(pub.VerifyData(_data, signature, scheme));
            Assert.ThrowsExactly<InvalidOperationException>(() => pub.SignData(_data, scheme));
            Assert.ThrowsExactly<InvalidOperationException>(() => pub.ExportPkcs8PrivateKey());
        }
        // from PublicKey object, the key value is a raw key and parameters are absent
        PublicKey publicKey = toPublicKey(spki);
        using (MLDsaKeyPair pub = MLDsaKeyPair.FromPublicKey(publicKey)) {
            Assert.IsTrue(pub.PublicOnly);
            Assert.IsTrue(pub.VerifyData(_data, signature, scheme));
        }
        // through the extension method
        using (AsymmetricKeyPair pub = publicKey.GetAsymmetricKeyPair()) {
            Assert.IsInstanceOfType<MLDsaKeyPair>(pub);
            Assert.IsTrue(pub.VerifyData(_data, signature, pub.CreateSignatureScheme()));
        }
        Assert.AreEqual(1952 * 8, publicKey.GetKeyLength());
    }
    [TestMethod]
    public void MLDsaPrivateKeyRoundTrips() {
        requireMLDsa();
        using MLDsaKeyPair key = MLDsaKeyPair.Generate(new Oid(AlgorithmOid.ML_DSA_44));
        SignatureScheme scheme = key.CreateSignatureScheme();
        Byte[] pkcs8 = key.ExportPkcs8PrivateKey();

        using MLDsaKeyPair imported = MLDsaKeyPair.FromPkcs8PrivateKey(pkcs8);
        Assert.IsFalse(imported.PublicOnly);
        Assert.AreEqual(AlgorithmOid.ML_DSA_44, imported.Oid.Value);
        // signed by imported key, verified by the original
        Assert.IsTrue(key.VerifyData(_data, imported.SignData(_data, scheme), scheme));
        CollectionAssert.AreEqual(key.ExportSubjectPublicKeyInfo(), imported.ExportSubjectPublicKeyInfo());
    }
    [TestMethod]
    public void MLDsaIgnoresHashAlgorithm() {
        requireMLDsa();
        using MLDsaKeyPair key = MLDsaKeyPair.Generate(new Oid(AlgorithmOid.ML_DSA_44));
        SignatureScheme scheme = key.CreateSignatureScheme(new Oid(AlgorithmOid.SHA512));
        Assert.AreEqual(AlgorithmOid.ML_DSA_44, scheme.AlgorithmId.Value);
        Assert.IsNull(scheme.HashAlgorithm);

        Byte[] signature = key.SignData(_data, new Oid(AlgorithmOid.SHA256));
        Assert.IsTrue(key.VerifyData(_data, signature, new Oid(AlgorithmOid.SHA384)));
    }
    [TestMethod]
    public void MLDsaRejectsUnsupportedOperations() {
        requireMLDsa();
        using MLDsaKeyPair key = MLDsaKeyPair.Generate(new Oid(AlgorithmOid.ML_DSA_65));
        SignatureScheme scheme = key.CreateSignatureScheme();
        Byte[] signature = key.SignData(_data, scheme);

        // pre-computed hash
        Assert.ThrowsExactly<NotSupportedException>(() => key.SignHash(_data, scheme));
        Assert.ThrowsExactly<NotSupportedException>(() => key.VerifyHash(_data, signature, scheme));
        // no alternate format
        Assert.ThrowsExactly<NotSupportedException>(() => key.CreateSignatureScheme(null, true));
        // scheme of another parameter set or another algorithm
        Assert.ThrowsExactly<NotSupportedException>(() => key.SignData(_data, SignatureScheme.CreateFromOid(new Oid(AlgorithmOid.ML_DSA_44))));
        Assert.ThrowsExactly<NotSupportedException>(() => key.SignData(_data, SignatureScheme.CreateClassic(new Oid(AlgorithmOid.RSA), new Oid(AlgorithmOid.SHA256))));
    }
    [TestMethod]
    public void MLDsaRejectsForeignAlgorithms() {
        // validation happens before the platform is touched, so no support check here
        Assert.ThrowsExactly<ArgumentNullException>(() => MLDsaKeyPair.Generate(null!));
        Assert.ThrowsExactly<ArgumentException>(() => MLDsaKeyPair.Generate(new Oid(AlgorithmOid.RSA)));
        Assert.ThrowsExactly<ArgumentException>(() => MLDsaKeyPair.Generate(new Oid(AlgorithmOid.SLH_DSA_SHA2_128S)));
        Assert.ThrowsExactly<ArgumentNullException>(() => MLDsaKeyPair.FromPublicKey(null!));
        Assert.ThrowsExactly<ArgumentNullException>(() => MLDsaKeyPair.FromSubjectPublicKeyInfo(null!));
        Assert.ThrowsExactly<ArgumentNullException>(() => MLDsaKeyPair.FromPkcs8PrivateKey(null!));
    }

    [TestMethod]
    public void SlhDsaRejectsForeignAlgorithms() {
        // validation happens before the platform is touched, so no support check here
        Assert.ThrowsExactly<ArgumentNullException>(() => SlhDsaKeyPair.Generate(null!));
        Assert.ThrowsExactly<ArgumentException>(() => SlhDsaKeyPair.Generate(new Oid(AlgorithmOid.RSA)));
        Assert.ThrowsExactly<ArgumentException>(() => SlhDsaKeyPair.Generate(new Oid(AlgorithmOid.ML_DSA_44)));
        Assert.ThrowsExactly<ArgumentNullException>(() => SlhDsaKeyPair.FromPublicKey(null!));
        Assert.ThrowsExactly<ArgumentNullException>(() => SlhDsaKeyPair.FromSubjectPublicKeyInfo(null!));
        Assert.ThrowsExactly<ArgumentNullException>(() => SlhDsaKeyPair.FromPkcs8PrivateKey(null!));
    }
    [TestMethod]
    [DataRow(AlgorithmOid.SLH_DSA_SHA2_128S, 32, 7856)]
    [DataRow(AlgorithmOid.SLH_DSA_SHA2_128F, 32, 17088)]
    [DataRow(AlgorithmOid.SLH_DSA_SHA2_192S, 48, 16224)]
    [DataRow(AlgorithmOid.SLH_DSA_SHA2_192F, 48, 35664)]
    [DataRow(AlgorithmOid.SLH_DSA_SHA2_256S, 64, 29792)]
    [DataRow(AlgorithmOid.SLH_DSA_SHA2_256F, 64, 49856)]
    [DataRow(AlgorithmOid.SLH_DSA_SHAKE_128S, 32, 7856)]
    [DataRow(AlgorithmOid.SLH_DSA_SHAKE_128F, 32, 17088)]
    [DataRow(AlgorithmOid.SLH_DSA_SHAKE_192S, 48, 16224)]
    [DataRow(AlgorithmOid.SLH_DSA_SHAKE_192F, 48, 35664)]
    [DataRow(AlgorithmOid.SLH_DSA_SHAKE_256S, 64, 29792)]
    [DataRow(AlgorithmOid.SLH_DSA_SHAKE_256F, 64, 49856)]
    public void SlhDsaSignAndVerify(String oid, Int32 publicKeySize, Int32 signatureSize) {
        requireSlhDsa();
        using SlhDsaKeyPair key = SlhDsaKeyPair.Generate(new Oid(oid));
        Assert.AreEqual(oid, key.Oid.Value);
        Assert.IsFalse(key.PublicOnly);
        Assert.AreEqual(publicKeySize * 8, key.KeySize);

        SignatureScheme scheme = key.CreateSignatureScheme();
        Assert.AreEqual(oid, scheme.AlgorithmId.Value);
        Assert.IsNull(scheme.Parameters);

        Byte[] signature = key.SignData(_data, scheme);
        Assert.HasCount(signatureSize, signature);
        Assert.IsTrue(key.VerifyData(_data, signature, scheme));
        Assert.IsFalse(key.VerifyData([.. _data, 9], signature, scheme));

        // public key and private key round-trips
        using SlhDsaKeyPair pub = SlhDsaKeyPair.FromSubjectPublicKeyInfo(key.ExportSubjectPublicKeyInfo());
        Assert.IsTrue(pub.PublicOnly);
        Assert.IsTrue(pub.VerifyData(_data, signature, scheme));
        using AsymmetricKeyPair viaExtension = toPublicKey(key.ExportSubjectPublicKeyInfo()).GetAsymmetricKeyPair();
        Assert.IsInstanceOfType<SlhDsaKeyPair>(viaExtension);
        using SlhDsaKeyPair imported = SlhDsaKeyPair.FromPkcs8PrivateKey(key.ExportPkcs8PrivateKey());
        Assert.IsTrue(key.VerifyData(_data, imported.SignData(_data, scheme), scheme));
    }
    [TestMethod]
    public void SlhDsaRejectsUnsupportedOperations() {
        requireSlhDsa();
        using SlhDsaKeyPair key = SlhDsaKeyPair.Generate(new Oid(AlgorithmOid.SLH_DSA_SHA2_128F));
        SignatureScheme scheme = key.CreateSignatureScheme();

        Assert.ThrowsExactly<NotSupportedException>(() => key.SignHash(_data, scheme));
        Assert.ThrowsExactly<NotSupportedException>(() => key.CreateSignatureScheme(null, true));
        Assert.ThrowsExactly<NotSupportedException>(() => key.SignData(_data, SignatureScheme.CreateFromOid(new Oid(AlgorithmOid.SLH_DSA_SHA2_128S))));
    }
}
