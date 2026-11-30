#pragma warning disable SYSLIB5006 // experimental PQC APIs are used to build a test certificate
using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.PKI.Cryptography;

namespace SysadminsLV.PKI.Tests.Cryptography;

[TestClass]
public class CryptSignerFactoryTests {
    static readonly Byte[] _data = [1, 2, 3, 4, 5, 6, 7, 8];
    static readonly Oid _sha256 = new(AlgorithmOid.SHA256);

    static void requireMLDsa() {
        if (!MLDsaKeyPair.IsSupported) {
            Assert.Inconclusive("ML-DSA is not supported on this platform.");
        }
    }
    static PublicKey toPublicKey(Byte[] spki) {
        return PublicKey.CreateFromSubjectPublicKeyInfo(spki, out _);
    }
    static X509Certificate2 createRsaCertificate(RSA rsa) {
        var request = new CertificateRequest("CN=test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
    }
    static X509Certificate2 createMLDsaCertificate(MLDsa key) {
        var request = new CertificateRequest(
            new X500DistinguishedName("CN=test"),
            toPublicKey(key.ExportSubjectPublicKeyInfo()),
            HashAlgorithmName.SHA256);
        X509Certificate2 pub = request.Create(
            new X500DistinguishedName("CN=test"),
            X509SignatureGenerator.CreateForMLDsa(key),
            DateTimeOffset.UtcNow.AddMinutes(-5),
            DateTimeOffset.UtcNow.AddDays(1),
            [1, 2, 3, 4]);
        try {
            return pub.CopyWithPrivateKey(key);
        } finally {
            pub.Dispose();
        }
    }

    [TestMethod]
    public void CreateVerifierFromPublicKeyVerifiesSignature() {
        using RSA rsa = RSA.Create(2048);
        using var key = new RsaPrivateKey(rsa);
        using CryptSigner signer = CryptSigner.CreateSigner(key, _sha256);
        Byte[] signature = signer.SignData(_data);

        using ICryptVerifier verifier = CryptSigner.CreateVerifier(toPublicKey(rsa.ExportSubjectPublicKeyInfo()), _sha256);
        Assert.AreEqual(AlgorithmOid.RSA, verifier.PublicKeyAlgorithm.Value);
        Assert.AreEqual(AlgorithmOid.SHA256, verifier.HashingAlgorithm!.Value);
        Assert.AreEqual(signer.SignatureAlgorithm.Value, verifier.SignatureAlgorithm.Value);
        Assert.IsTrue(verifier.VerifyData(_data, signature));
        Assert.IsFalse(verifier.VerifyData([.. _data, 9], signature));
    }
    [TestMethod]
    public void CreateVerifierFromCertificateVerifiesSignature() {
        using RSA rsa = RSA.Create(2048);
        using X509Certificate2 cert = createRsaCertificate(rsa);
        using CryptSigner signer = CryptSigner.CreateSigner(cert, _sha256);
        Byte[] signature = signer.SignData(_data);

        using ICryptVerifier verifier = CryptSigner.CreateVerifier(cert, _sha256);
        Assert.IsTrue(verifier.VerifyData(_data, signature));
    }
    [TestMethod]
    public void CreateVerifierWithSchemeUsesScheme() {
        using RSA rsa = RSA.Create(2048);
        using var key = new RsaPrivateKey(rsa);
        SignatureScheme pss = SignatureScheme.CreatePss(_sha256);
        using CryptSigner signer = CryptSigner.CreateSigner(key, pss);
        Byte[] signature = signer.SignData(_data);

        using ICryptVerifier verifier = CryptSigner.CreateVerifier(toPublicKey(rsa.ExportSubjectPublicKeyInfo()), pss);
        Assert.AreEqual(AlgorithmOid.RSA_PSS, verifier.SignatureAlgorithm.Value);
        Assert.IsTrue(verifier.VerifyData(_data, signature));
        // PKCS#1 v1.5 verifier doesn't accept PSS signature
        using ICryptVerifier pkcs1 = CryptSigner.CreateVerifier(toPublicKey(rsa.ExportSubjectPublicKeyInfo()), _sha256);
        Assert.IsFalse(pkcs1.VerifyData(_data, signature));
    }
    [TestMethod]
    public void CreateVerifierFromKeyPairDoesNotDisposeCallerKey() {
        using RSA rsa = RSA.Create(2048);
        using var key = new RsaPrivateKey(rsa);
        using (ICryptVerifier verifier = CryptSigner.CreateVerifier(key, _sha256)) {
            Assert.IsNotNull(verifier);
        }
        // the key pair remains usable after the verifier is disposed
        Assert.IsTrue(key.VerifyData(_data, key.SignData(_data, _sha256), _sha256));
    }
    [TestMethod]
    public void FactoriesRejectNullArguments() {
        using RSA rsa = RSA.Create(2048);
        using var key = new RsaPrivateKey(rsa);
        SignatureScheme scheme = SignatureScheme.CreatePss(_sha256);

        Assert.ThrowsExactly<ArgumentNullException>(() => CryptSigner.CreateSigner((AsymmetricKeyPair)null!, _sha256));
        Assert.ThrowsExactly<ArgumentNullException>(() => CryptSigner.CreateSigner((X509Certificate2)null!, _sha256));
        Assert.ThrowsExactly<ArgumentNullException>(() => CryptSigner.CreateSigner(key, (SignatureScheme)null!));
        Assert.ThrowsExactly<ArgumentNullException>(() => CryptSigner.CreateVerifier((AsymmetricKeyPair)null!, _sha256));
        Assert.ThrowsExactly<ArgumentNullException>(() => CryptSigner.CreateVerifier((PublicKey)null!, _sha256));
        Assert.ThrowsExactly<ArgumentNullException>(() => CryptSigner.CreateVerifier((X509Certificate2)null!, _sha256));
        Assert.ThrowsExactly<ArgumentNullException>(() => CryptSigner.CreateVerifier(key, (SignatureScheme)null!));
        Assert.ThrowsExactly<ArgumentNullException>(() => CryptSigner.CreateVerifier((PublicKey)null!, scheme));
    }
    [TestMethod]
    public void FactoryRejectsSchemeOfAnotherKeyAlgorithm() {
        using RSA rsa = RSA.Create(2048);
        using var key = new RsaPrivateKey(rsa);

        Assert.ThrowsExactly<NotSupportedException>(() => CryptSigner.CreateVerifier(key, SignatureScheme.CreateSpecifiedEcdsa(_sha256)));
    }
    [TestMethod]
    public void ObsoleteConstructorsStillWork() {
        using RSA rsa = RSA.Create(2048);
        using var key = new RsaPrivateKey(rsa);
#pragma warning disable CS0618
        using var signer = new CryptSigner(key, _sha256);
#pragma warning restore CS0618
        Assert.IsTrue(signer.VerifyData(_data, signer.SignData(_data)));
    }

    [TestMethod]
    public void MLDsaSignerHasNoHashAlgorithm() {
        requireMLDsa();
        using MLDsaKeyPair key = MLDsaKeyPair.Generate(new Oid(AlgorithmOid.ML_DSA_65));
        using CryptSigner signer = CryptSigner.CreateSigner(key);
        Assert.AreEqual(AlgorithmOid.ML_DSA_65, signer.PublicKeyAlgorithm.Value);
        Assert.AreEqual(AlgorithmOid.ML_DSA_65, signer.SignatureAlgorithm.Value);
        Assert.IsNull(signer.HashingAlgorithm);
        Assert.AreEqual(AlgorithmOid.ML_DSA_65, signer.GetAlgorithmIdentifier().AlgorithmId.Value);

        Byte[] signature = signer.SignData(_data);
        Assert.IsTrue(signer.VerifyData(_data, signature));
        Assert.IsFalse(signer.VerifyData([.. _data, 9], signature));
        // a hash algorithm doesn't change a scheme without a hash
        signer.HashingAlgorithm = _sha256;
        Assert.IsNull(signer.HashingAlgorithm);
        Assert.IsTrue(signer.VerifyData(_data, signature));
    }
    [TestMethod]
    public void MLDsaVerifierFromPublicKeyVerifiesSignature() {
        requireMLDsa();
        using MLDsaKeyPair key = MLDsaKeyPair.Generate(new Oid(AlgorithmOid.ML_DSA_44));
        using CryptSigner signer = CryptSigner.CreateSigner(key);
        Byte[] signature = signer.SignData(_data);

        using ICryptVerifier verifier = CryptSigner.CreateVerifier(toPublicKey(key.ExportSubjectPublicKeyInfo()));
        Assert.IsNull(verifier.HashingAlgorithm);
        Assert.IsTrue(verifier.VerifyData(_data, signature));
        Assert.IsFalse(verifier.VerifyData(_data, new Byte[signature.Length]));
    }
    [TestMethod]
    public void MLDsaSignerRejectsClassicSchemeAndHashBasedOperations() {
        requireMLDsa();
        using MLDsaKeyPair key = MLDsaKeyPair.Generate(new Oid(AlgorithmOid.ML_DSA_44));
        using CryptSigner signer = CryptSigner.CreateSigner(key);

        Assert.ThrowsExactly<NotSupportedException>(() => CryptSigner.CreateSigner(key, SignatureScheme.CreatePss(_sha256)));
#pragma warning disable CS0618
        Assert.ThrowsExactly<NotSupportedException>(() => signer.SignHash(new Byte[32]));
        Assert.ThrowsExactly<NotSupportedException>(() => signer.VerifyHash(new Byte[32], new Byte[2420]));
#pragma warning restore CS0618
    }
    [TestMethod]
    public void MLDsaCertificateSignerAcquiresPrivateKey() {
        requireMLDsa();
        using MLDsa mldsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        using X509Certificate2 cert = createMLDsaCertificate(mldsa);
        Assert.IsTrue(cert.HasPrivateKey);

        using CryptSigner signer = CryptSigner.CreateSigner(cert);
        Assert.AreEqual(AlgorithmOid.ML_DSA_65, signer.PublicKeyAlgorithm.Value);
        Assert.IsNull(signer.HashingAlgorithm);
        Byte[] signature = signer.SignData(_data);

        using ICryptVerifier verifier = CryptSigner.CreateVerifier(cert);
        Assert.IsTrue(verifier.VerifyData(_data, signature));
    }
}
