#pragma warning disable SYSLIB5006 // experimental PQC APIs are used to cross-check the implementation
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.PKI.Cryptography;

namespace SysadminsLV.PKI.Tests.Cryptography;

/// <summary>
/// Known-answer tests for ML-DSA in X.509 (RFC 9881, Appendix C). The examples are produced by independent implementations,
/// see <c>TestData\rfc9881-examples.pem</c>, so they prove interoperability, unlike round-trip tests.
/// </summary>
[TestClass]
public class MLDsaKnownAnswerTests {
    // order of PEM blocks in the file follows the Appendix C: private keys (seed, expanded, both) for each parameter set,
    // public keys, certificates and inconsistent private keys
    static readonly Lazy<List<Byte[]>> _blocks = new(() => {
        String path = Path.Combine(AppContext.BaseDirectory, "Cryptography", "TestData", "rfc9881-examples.pem");
        var blocks = new List<Byte[]>();
        var base64 = new System.Text.StringBuilder();
        foreach (String line in File.ReadLines(path)) {
            if (line.StartsWith("-----BEGIN", StringComparison.Ordinal)) {
                base64.Clear();
            } else if (line.StartsWith("-----END", StringComparison.Ordinal)) {
                blocks.Add(Convert.FromBase64String(base64.ToString()));
            } else if (!line.StartsWith('#')) {
                base64.Append(line.Trim());
            }
        }

        return blocks;
    });
    static readonly String[] _algorithms = [AlgorithmOid.ML_DSA_44, AlgorithmOid.ML_DSA_65, AlgorithmOid.ML_DSA_87];

    public static IEnumerable<Object[]> ParameterSets => [[0], [1], [2]];

    static Byte[] seedKey(Int32 level) => _blocks.Value[level * 3];
    static Byte[] expandedKey(Int32 level) => _blocks.Value[level * 3 + 1];
    static Byte[] bothKey(Int32 level) => _blocks.Value[level * 3 + 2];
    static Byte[] publicKey(Int32 level) => _blocks.Value[9 + level];
    static Byte[] certificate(Int32 level) => _blocks.Value[12 + level];
    static Byte[] inconsistentKey(Int32 index) => _blocks.Value[15 + index];

    static void requireSupported() {
        if (!MLDsaKeyPair.IsSupported) {
            Assert.Inconclusive("ML-DSA is not supported on this platform.");
        }
    }

    [TestMethod]
    public void TestAllExamplesAreLoaded() {
        Assert.AreEqual(18, _blocks.Value.Count);
    }
    [TestMethod]
    [DynamicData(nameof(ParameterSets))]
    public void TestPublicKeyExample(Int32 level) {
        requireSupported();
        using MLDsaKeyPair key = MLDsaKeyPair.FromSubjectPublicKeyInfo(publicKey(level));

        Assert.AreEqual(_algorithms[level], key.Oid.Value);
        Assert.IsTrue(key.PublicOnly);
        // algorithm identifier must not have parameters, and the encoding must match the reference
        CollectionAssert.AreEqual(publicKey(level), key.ExportSubjectPublicKeyInfo());
    }
    [TestMethod]
    [DynamicData(nameof(ParameterSets))]
    public void TestCertificateExample(Int32 level) {
        requireSupported();
        Byte[] raw = certificate(level);
        var blob = new SignedContentBlob(raw, ContentBlobType.SignedBlob);

        Assert.AreEqual(_algorithms[level], blob.SignatureAlgorithm.AlgorithmId.Value);
        Assert.IsNull(blob.SignatureAlgorithm.Parameters, "ML-DSA algorithm identifier must not have parameters");
        using var cert = X509CertificateLoader.LoadCertificate(raw);
        Assert.AreEqual(_algorithms[level], cert.PublicKey.Oid.Value);
        Assert.IsTrue(CryptSigner.VerifyData(blob, cert.PublicKey), "RFC example certificate signature is not accepted");

        // the certificate carries the public key from the key example
        using MLDsaKeyPair certKey = MLDsaKeyPair.FromPublicKey(cert.PublicKey);
        CollectionAssert.AreEqual(publicKey(level), certKey.ExportSubjectPublicKeyInfo());
    }
    [TestMethod]
    [DynamicData(nameof(ParameterSets))]
    public void TestCertificateSignatureIsNotAcceptedAfterModification(Int32 level) {
        requireSupported();
        Byte[] raw = certificate(level);
        using var cert = X509CertificateLoader.LoadCertificate(raw);
        // flip a bit in the subject name, which is in the signed part
        Byte[] modified = [.. raw];
        Int32 index = raw.AsSpan().IndexOf("LAMPS"u8);
        Assert.IsGreaterThan(0, index);
        modified[index] ^= 1;
        var blob = new SignedContentBlob(modified, ContentBlobType.SignedBlob);

        Assert.IsFalse(CryptSigner.VerifyData(blob, cert.PublicKey));
    }
    [TestMethod]
    [DynamicData(nameof(ParameterSets))]
    public void TestSeedPrivateKeyExample(Int32 level) {
        requireSupported();
        using MLDsaKeyPair key = MLDsaKeyPair.FromPkcs8PrivateKey(seedKey(level));

        Assert.IsFalse(key.PublicOnly);
        CollectionAssert.AreEqual(publicKey(level), key.ExportSubjectPublicKeyInfo());
    }
    [TestMethod]
    [DynamicData(nameof(ParameterSets))]
    public void TestExpandedPrivateKeyExample(Int32 level) {
        requireSupported();
        using MLDsaKeyPair key = MLDsaKeyPair.FromPkcs8PrivateKey(expandedKey(level));

        CollectionAssert.AreEqual(publicKey(level), key.ExportSubjectPublicKeyInfo());
    }
    [TestMethod]
    [DynamicData(nameof(ParameterSets))]
    public void TestBothPrivateKeyExample(Int32 level) {
        requireSupported();
        using MLDsaKeyPair key = MLDsaKeyPair.FromPkcs8PrivateKey(bothKey(level));

        CollectionAssert.AreEqual(publicKey(level), key.ExportSubjectPublicKeyInfo());
    }
    [TestMethod]
    [DynamicData(nameof(ParameterSets))]
    public void TestPrivateKeyExportIsSeedFormat(Int32 level) {
        requireSupported();
        using MLDsaKeyPair key = MLDsaKeyPair.FromPkcs8PrivateKey(seedKey(level));

        // RFC 9881 §6: the seed format is the preferred format
        CollectionAssert.AreEqual(seedKey(level), key.ExportPkcs8PrivateKey());
    }
    [TestMethod]
    [DynamicData(nameof(ParameterSets))]
    public void TestSignWithExampleKeyAndVerifyWithExampleCertificate(Int32 level) {
        requireSupported();
        using MLDsaKeyPair signer = MLDsaKeyPair.FromPkcs8PrivateKey(seedKey(level));
        using var cert = X509CertificateLoader.LoadCertificate(certificate(level));
        using MLDsaKeyPair verifier = MLDsaKeyPair.FromPublicKey(cert.PublicKey);
        Byte[] data = [1, 2, 3, 4, 5];
        SignatureScheme scheme = signer.CreateSignatureScheme();
        Byte[] signature = signer.SignData(data, scheme);

        Assert.IsTrue(verifier.VerifyData(data, signature, verifier.CreateSignatureScheme()));
        Assert.IsFalse(verifier.VerifyData([.. data, 6], signature, verifier.CreateSignatureScheme()));
    }
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    public void TestInconsistentPrivateKeysAreRejected(Int32 index) {
        requireSupported();
        // RFC 9881 §8.2 and C.4: seed and expanded key do not match, the key must not be accepted
        Assert.ThrowsExactly<CryptographicException>(() => MLDsaKeyPair.FromPkcs8PrivateKey(inconsistentKey(index)).Dispose());
    }
}
