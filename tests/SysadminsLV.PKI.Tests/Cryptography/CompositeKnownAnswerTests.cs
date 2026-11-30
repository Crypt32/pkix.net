using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.PKI.Cryptography;

namespace SysadminsLV.PKI.Tests.Cryptography;

/// <summary>
/// Known-answer tests for composite ML-DSA (RFC 10073). Vectors are produced by the independent reference implementation
/// of the specification, see <c>TestData\composite-mldsa-testvectors.json</c>. Unlike round-trip tests, they prove that
/// signatures, keys and certificates interoperate with other implementations.
/// </summary>
[TestClass]
public class CompositeKnownAnswerTests {
    static readonly Lazy<JsonElement> _vectors = new(() => {
        String path = Path.Combine(AppContext.BaseDirectory, "Cryptography", "TestData", "composite-mldsa-testvectors.json");

        return JsonDocument.Parse(File.ReadAllText(path)).RootElement.Clone();
    });

    public static IEnumerable<Object[]> TestCases {
        get {
            foreach (JsonElement test in _vectors.Value.GetProperty("tests").EnumerateArray()) {
                String tcId = test.GetProperty("tcId").GetString()!;
                // plain ML-DSA vectors are provided by the specification for debugging only
                if (findOid(tcId) is not null) {
                    yield return [tcId];
                }
            }
        }
    }

    // test case name is the algorithm name: 'id-MLDSA65-ECDSA-brainpoolP256r1-SHA512', the library uses short names for brainpool curves
    static String? findOid(String tcId) {
        String name = tcId.Replace("id-", String.Empty)
            .Replace("brainpoolP256r1", "BP256")
            .Replace("brainpoolP384r1", "BP384");

        return SignatureSchemeRegistry.GetCompositeOids().FirstOrDefault(x => SignatureSchemeRegistry.FindComposite(x)!.Name == name);
    }
    static JsonElement getTest(String tcId) {
        return _vectors.Value.GetProperty("tests").EnumerateArray().Single(x => x.GetProperty("tcId").GetString() == tcId);
    }
    static Byte[] getBytes(JsonElement element, String name) {
        return Convert.FromBase64String(element.GetProperty(name).GetString()!);
    }
    static Byte[] getMessage() {
        return Convert.FromBase64String(_vectors.Value.GetProperty("m").GetString()!);
    }
    // ECDSA private keys must match byte-for-byte. RSA private exponent is not unique (phi(n) or lambda(n) based), the platform may export
    // another valid value, so for RSA only the ML-DSA seed is compared and the re-imported key must be the same key.
    static void assertPrivateKeyEquivalent(String tcId, Byte[] expected, Byte[] actual) {
        if (SignatureSchemeRegistry.FindComposite(findOid(tcId)!)!.TraditionalRsaKeySize == 0) {
            CollectionAssert.AreEqual(expected, actual);

            return;
        }
        CollectionAssert.AreEqual(expected.Take(32).ToArray(), actual.Take(32).ToArray());
        using CompositeKeyPair reference = CompositeKeyPair.FromRawPrivateKey(new Oid(findOid(tcId)!), expected);
        using CompositeKeyPair roundTripped = CompositeKeyPair.FromRawPrivateKey(new Oid(findOid(tcId)!), actual);
        CollectionAssert.AreEqual(reference.ExportRawPublicKey(), roundTripped.ExportRawPublicKey());
    }
    static void requireSupported(String tcId) {
        if (!CompositeKeyPair.IsSupported) {
            Assert.Inconclusive("ML-DSA is not supported on this platform.");
        }
        // component algorithms, such as brainpool curves, may not be supported by the platform
        try {
            using CompositeKeyPair _ = CompositeKeyPair.Generate(new Oid(findOid(tcId)!));
        } catch (PlatformNotSupportedException) {
            Assert.Inconclusive($"Components of '{tcId}' are not supported on this platform.");
        }
    }

    [TestMethod]
    public void TestMessageIsExpected() {
        Assert.AreEqual("The quick brown fox jumps over the lazy dog.", Encoding.ASCII.GetString(getMessage()));
    }
    [TestMethod]
    [DynamicData(nameof(TestCases))]
    public void TestLabelMatchesAlgorithmName(String tcId) {
        // labels are the part of the signed message representative: a typo is invisible for round-trip tests
        CompositeSignatureSchemeParams parameters = SignatureSchemeRegistry.FindComposite(findOid(tcId)!)!;
        // RFC 10073 labels use short names of brainpool curves: 'COMPSIG-MLDSA65-ECDSA-BP256-SHA512'
        String expected = "COMPSIG-" + tcId.Replace("id-", String.Empty).Replace("brainpoolP256r1", "BP256").Replace("brainpoolP384r1", "BP384");

        Assert.AreEqual(expected, parameters.Label);
    }
    [TestMethod]
    [DynamicData(nameof(TestCases))]
    public void TestVerifyReferenceSignature(String tcId) {
        requireSupported(tcId);
        JsonElement test = getTest(tcId);
        using CompositeKeyPair key = CompositeKeyPair.FromRawPublicKey(new Oid(findOid(tcId)!), getBytes(test, "pk"));
        SignatureScheme scheme = key.CreateSignatureScheme();
        Byte[] signature = key.DecodeSignature(getBytes(test, "s"));

        Assert.IsTrue(key.VerifyData(getMessage(), signature, scheme), "reference signature is rejected");
        Assert.IsFalse(key.VerifyData([.. getMessage(), 0], signature, scheme), "signature is valid for other message");
        // the other signature is computed with non-empty context, and must not be accepted as a signature with empty context
        Assert.IsFalse(key.VerifyData(getMessage(), key.DecodeSignature(getBytes(test, "sWithContext")), scheme));
    }
    [TestMethod]
    [DynamicData(nameof(TestCases))]
    public void TestSignatureEncodingRoundTrip(String tcId) {
        requireSupported(tcId);
        JsonElement test = getTest(tcId);
        using CompositeKeyPair key = CompositeKeyPair.FromRawPublicKey(new Oid(findOid(tcId)!), getBytes(test, "pk"));
        Byte[] encoded = getBytes(test, "s");

        CollectionAssert.AreEqual(encoded, key.EncodeSignature(key.DecodeSignature(encoded)));
    }
    [TestMethod]
    [DynamicData(nameof(TestCases))]
    public void TestRawPrivateKeyProducesReferencePublicKey(String tcId) {
        requireSupported(tcId);
        JsonElement test = getTest(tcId);
        using CompositeKeyPair key = CompositeKeyPair.FromRawPrivateKey(new Oid(findOid(tcId)!), getBytes(test, "sk"));

        CollectionAssert.AreEqual(getBytes(test, "pk"), key.ExportRawPublicKey());
    }
    [TestMethod]
    [DynamicData(nameof(TestCases))]
    public void TestRawPrivateKeyRoundTrip(String tcId) {
        requireSupported(tcId);
        JsonElement test = getTest(tcId);
        Byte[] sk = getBytes(test, "sk");
        using CompositeKeyPair key = CompositeKeyPair.FromRawPrivateKey(new Oid(findOid(tcId)!), sk);

        assertPrivateKeyEquivalent(tcId, sk, key.ExportRawPrivateKey());
    }
    [TestMethod]
    [DynamicData(nameof(TestCases))]
    public void TestPkcs8PrivateKey(String tcId) {
        requireSupported(tcId);
        JsonElement test = getTest(tcId);
        Byte[] pkcs8 = getBytes(test, "sk_pkcs8");
        using CompositeKeyPair key = CompositeKeyPair.FromPkcs8PrivateKey(pkcs8);

        CollectionAssert.AreEqual(getBytes(test, "pk"), key.ExportRawPublicKey());
        Byte[] exported = key.ExportPkcs8PrivateKey();
        if (SignatureSchemeRegistry.FindComposite(findOid(tcId)!)!.TraditionalRsaKeySize == 0) {
            CollectionAssert.AreEqual(pkcs8, exported);

            return;
        }
        // RSA private exponent is not unique and the platform may compute another valid value, so the keys are compared semantically
        using CompositeKeyPair reimported = CompositeKeyPair.FromPkcs8PrivateKey(exported);
        CollectionAssert.AreEqual(key.ExportRawPublicKey(), reimported.ExportRawPublicKey());
        CollectionAssert.AreEqual(key.ExportRawPrivateKey().Take(32).ToArray(), reimported.ExportRawPrivateKey().Take(32).ToArray());
    }
    [TestMethod]
    [DynamicData(nameof(TestCases))]
    public void TestSignWithReferencePrivateKey(String tcId) {
        requireSupported(tcId);
        JsonElement test = getTest(tcId);
        using CompositeKeyPair privateKey = CompositeKeyPair.FromPkcs8PrivateKey(getBytes(test, "sk_pkcs8"));
        using CompositeKeyPair publicKey = CompositeKeyPair.FromRawPublicKey(new Oid(findOid(tcId)!), getBytes(test, "pk"));
        SignatureScheme scheme = privateKey.CreateSignatureScheme();
        Byte[] signature = privateKey.SignData(getMessage(), scheme);

        Assert.IsTrue(publicKey.VerifyData(getMessage(), signature, scheme));
    }
    [TestMethod]
    [DynamicData(nameof(TestCases))]
    public void TestCertificate(String tcId) {
        requireSupported(tcId);
        JsonElement test = getTest(tcId);
        Byte[] rawCert = getBytes(test, "x5c");
        var blob = new SignedContentBlob(rawCert, ContentBlobType.SignedBlob);

        Assert.AreEqual(findOid(tcId), blob.SignatureAlgorithm.AlgorithmId.Value);
        Assert.IsNull(blob.SignatureAlgorithm.Parameters, "composite algorithm identifier must not have parameters");

        // the certificate carries the same public key as the raw one
        using var cert = X509CertificateLoader.LoadCertificate(rawCert);
        CollectionAssert.AreEqual(getBytes(test, "pk"), cert.PublicKey.EncodedKeyValue.RawData);
        Assert.AreEqual(findOid(tcId), cert.PublicKey.Oid.Value);
        // self-signed certificate is verified with the library
        Assert.IsTrue(CryptSigner.VerifyData(blob, cert.PublicKey), "self-signed certificate is not valid");
    }
}
