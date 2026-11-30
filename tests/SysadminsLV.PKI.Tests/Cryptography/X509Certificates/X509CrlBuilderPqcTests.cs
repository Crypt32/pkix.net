#pragma warning disable SYSLIB5006 // experimental PQC APIs are used to build a test certificate
using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.PKI.Cryptography;
using SysadminsLV.PKI.Cryptography.X509Certificates;

namespace SysadminsLV.PKI.Tests.Cryptography.X509Certificates;

[TestClass]
public class X509CrlBuilderPqcTests {
    static X509Certificate2 createMLDsaCaCertificate(MLDsa key) {
        var request = new CertificateRequest(
            new X500DistinguishedName("CN=PQC Test CA"),
            PublicKey.CreateFromSubjectPublicKeyInfo(key.ExportSubjectPublicKeyInfo(), out _),
            HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        using X509Certificate2 pub = request.Create(
            new X500DistinguishedName("CN=PQC Test CA"),
            X509SignatureGenerator.CreateForMLDsa(key),
            DateTimeOffset.UtcNow.AddMinutes(-5),
            DateTimeOffset.UtcNow.AddDays(30),
            [1, 2, 3, 4]);

        return pub.CopyWithPrivateKey(key);
    }

    [TestMethod]
    public void BuildAndSignWithMLDsaProducesVerifiableCrl() {
        if (!MLDsaKeyPair.IsSupported) {
            Assert.Inconclusive("ML-DSA is not supported on this platform.");
        }
        using MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        using X509Certificate2 ca = createMLDsaCaCertificate(key);
        using CryptSigner signer = CryptSigner.CreateSigner(ca);
        var builder = new X509CrlBuilder {
            ThisUpdate = DateTime.UtcNow.AddMinutes(-1),
            NextUpdate = DateTime.UtcNow.AddDays(7)
        };

        X509CRL2 crl = builder.BuildAndSign(signer);
        // re-parse from encoded form
        var parsed = new X509CRL2(crl.RawData);

        Assert.AreEqual(AlgorithmOid.ML_DSA_65, parsed.SignatureAlgorithm.Value);
        Assert.IsTrue(parsed.VerifySignature(ca));
    }
    [TestMethod]
    public void CrlSignedWithMLDsaFailsVerificationWithAnotherKey() {
        if (!MLDsaKeyPair.IsSupported) {
            Assert.Inconclusive("ML-DSA is not supported on this platform.");
        }
        using MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        using MLDsa otherKey = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        using X509Certificate2 ca = createMLDsaCaCertificate(key);
        using X509Certificate2 other = createMLDsaCaCertificate(otherKey);
        using CryptSigner signer = CryptSigner.CreateSigner(ca);

        X509CRL2 crl = new X509CrlBuilder {
            ThisUpdate = DateTime.UtcNow.AddMinutes(-1),
            NextUpdate = DateTime.UtcNow.AddDays(7)
        }.BuildAndSign(signer);

        Assert.IsFalse(crl.VerifySignature(other));
    }
}
