#pragma warning disable SYSLIB5006 // experimental PQC APIs are used to build a test certificate
using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.PKI.Cryptography;
using SysadminsLV.PKI.Cryptography.Pkcs;

namespace SysadminsLV.PKI.Tests.Cryptography.Pkcs;

[TestClass]
public class CmsDigestAlgorithmTests {
    static readonly Oid _data = new("1.2.840.113549.1.7.1");
    static readonly Oid _sha512 = new(AlgorithmOid.SHA512);
    static readonly Oid _sha256 = new(AlgorithmOid.SHA256);
    static readonly Byte[] _content = [0x04, 0x03, 1, 2, 3];

    static X509Certificate2 createMLDsaCertificate(MLDsa key) {
        var request = new CertificateRequest(
            new X500DistinguishedName("CN=test"),
            PublicKey.CreateFromSubjectPublicKeyInfo(key.ExportSubjectPublicKeyInfo(), out _),
            HashAlgorithmName.SHA256);
        using X509Certificate2 pub = request.Create(
            new X500DistinguishedName("CN=test"),
            X509SignatureGenerator.CreateForMLDsa(key),
            DateTimeOffset.UtcNow.AddMinutes(-5),
            DateTimeOffset.UtcNow.AddDays(1),
            [1, 2, 3, 4]);

        return pub.CopyWithPrivateKey(key);
    }
    static X509Certificate2 createRsaCertificate(RSA rsa) {
        var request = new CertificateRequest("CN=test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
    }
    static void requireMLDsa() {
        if (!MLDsaKeyPair.IsSupported) {
            Assert.Inconclusive("ML-DSA is not supported on this platform.");
        }
    }

    // CheckSignature can't be used here, because it fails to look up the signer certificate (pre-existing issue in X509IssuerSerial decoding).
    static void assertSignatureIsValid(DefaultSignedPkcs7 cms, X509Certificate2 cert) {
        PkcsSignerInfo signerInfo = cms.SignerInfos[0];
        using ICryptVerifier verifier = CryptSigner.CreateVerifier(cert, Oid.FromOidValue(signerInfo.HashAlgorithm.AlgorithmId.Value!, OidGroup.HashAlgorithm));
        Byte[] data = signerInfo.AuthenticatedAttributes.Encode();
        data[0] = 0x31;
        Assert.IsTrue(verifier.VerifyData(data, signerInfo.EncryptedHash));
    }

    [TestMethod]
    public void MLDsaSignerRequiresDigestAlgorithm() {
        requireMLDsa();
        using MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        using X509Certificate2 cert = createMLDsaCertificate(key);
        using CryptSigner signer = CryptSigner.CreateSigner(cert);

        Assert.ThrowsExactly<InvalidOperationException>(() => new SignedCmsBuilder(_data, _content).Sign(signer));
    }
    [TestMethod]
    public void MLDsaSignerSignsWithExplicitDigestAlgorithm() {
        requireMLDsa();
        using MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        using X509Certificate2 cert = createMLDsaCertificate(key);
        using CryptSigner signer = CryptSigner.CreateSigner(cert);

        DefaultSignedPkcs7 cms = new SignedCmsBuilder(_data, _content).Sign(signer, null, _sha512);

        Assert.AreEqual(1, cms.DigestAlgorithms.Count);
        Assert.AreEqual(AlgorithmOid.SHA512, cms.DigestAlgorithms[0].AlgorithmId.Value);
        Assert.AreEqual(AlgorithmOid.SHA512, cms.SignerInfos[0].HashAlgorithm.AlgorithmId.Value);
        Assert.AreEqual(AlgorithmOid.ML_DSA_65, cms.SignerInfos[0].EncryptedHashAlgorithm.AlgorithmId.Value);
        Assert.IsTrue(cms.CheckHash(true));
        assertSignatureIsValid(cms, cert);
    }
    [TestMethod]
    public void ClassicSignerTakesDigestAlgorithmFromSigner() {
        using RSA rsa = RSA.Create(2048);
        using X509Certificate2 cert = createRsaCertificate(rsa);
        using CryptSigner signer = CryptSigner.CreateSigner(cert, _sha256);

        DefaultSignedPkcs7 cms = new SignedCmsBuilder(_data, _content).Sign(signer);

        Assert.AreEqual(AlgorithmOid.SHA256, cms.SignerInfos[0].HashAlgorithm.AlgorithmId.Value);
        Assert.AreEqual(AlgorithmOid.SHA256, cms.DigestAlgorithms[0].AlgorithmId.Value);
        assertSignatureIsValid(cms, cert);
    }
    [TestMethod]
    public void ClassicSignerRejectsDifferentDigestAlgorithm() {
        using RSA rsa = RSA.Create(2048);
        using X509Certificate2 cert = createRsaCertificate(rsa);
        using CryptSigner signer = CryptSigner.CreateSigner(cert, _sha256);

        Assert.ThrowsExactly<NotSupportedException>(() => new SignedCmsBuilder(_data, _content).Sign(signer, null, _sha512));
    }
}
