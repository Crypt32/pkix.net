using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.PKI.Cryptography;
using SysadminsLV.PKI.Cryptography.X509Certificates;
using SysadminsLV.PKI.Tests.Properties;

namespace SysadminsLV.PKI.Tests.Cryptography.X509Certificates;

[TestClass]
public class X509CrlBuilderTests {
    static X509CrlBuilder createBuilder() {
        var builder = new X509CrlBuilder {
            Version = 2,
            ThisUpdate = DateTime.Now.AddMinutes(-1),
            NextUpdate = DateTime.Now.AddDays(7)
        };
        var revocationDate = DateTime.Now.AddDays(-1);
        for (Int32 i = 0; i < 100; i++) {
            builder.RevokedCertificates.Add(new X509CRLEntry(i.ToString(), revocationDate, 3));
        }

        return builder;
    }
    static X509Certificate2 createCa(CertificateRequest request) {
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(30));
    }
    static void assertSignedCrl(X509CrlBuilder builder, X509Certificate2 ca, ICryptSigner signer, String expectedAlgorithm) {
        X509CRL2 crl = builder.BuildAndSign(signer);
        // re-parse from encoded form
        var parsed = new X509CRL2(crl.RawData);

        Assert.AreEqual(expectedAlgorithm, parsed.SignatureAlgorithm.Value);
        Assert.AreEqual(100, parsed.RevokedCertificates.Count);
        Assert.IsTrue(parsed.VerifySignature(ca));
        var blob = new SignedContentBlob(crl.RawData, ContentBlobType.SignedBlob);
        Assert.IsTrue(CryptSigner.VerifyData(blob, ca.PublicKey));
    }

    [TestMethod]
    public void BuildAndHashProducesCrlWithExpectedContent() {
        using var issuer = new X509Certificate2(Convert.FromBase64String(Resources.CRLIssuer));
        X509CrlBuilder builder = createBuilder();

        X509CRL2 crl = builder.BuildAndHash(issuer);

        Assert.AreEqual(2, crl.Version);
        Assert.AreEqual(issuer.Subject, crl.Issuer);
        Assert.AreEqual(2, crl.Extensions.Count);
        Assert.AreEqual(100, crl.RevokedCertificates.Count);
        Assert.AreEqual("00", crl.RevokedCertificates[0].SerialNumber);
    }
    [TestMethod]
    public void BuildAndSignWithRsaProducesVerifiableCrl() {
        using RSA key = RSA.Create(2048);
        using X509Certificate2 ca = createCa(new CertificateRequest("CN=RSA Test CA", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        using CryptSigner signer = CryptSigner.CreateSigner(ca, new Oid(AlgorithmOid.SHA256));

        assertSignedCrl(createBuilder(), ca, signer, AlgorithmOid.SHA256_RSA);
    }
    [TestMethod]
    public void BuildAndSignWithEcdsaProducesVerifiableCrl() {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 ca = createCa(new CertificateRequest("CN=ECDSA Test CA", key, HashAlgorithmName.SHA512));
        using CryptSigner signer = CryptSigner.CreateSigner(ca, new Oid(AlgorithmOid.SHA512));

        assertSignedCrl(createBuilder(), ca, signer, AlgorithmOid.SHA512_ECDSA);
    }
}
