using System;
using System.Linq;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;
using SysadminsLV.PKI.Cryptography;

namespace SysadminsLV.PKI.Tests.Cryptography;

[TestClass]
public class SignedContentBlobTests {
    static readonly Byte[] _tbs = [0x30, 0x03, 0x02, 0x01, 0x05];
    static readonly Oid _sha256 = new(AlgorithmOid.SHA256);
    // AlgorithmIdentifier: sha256ECDSA (1.2.840.10045.4.3.2), no parameters
    static readonly Byte[] _ecdsaAlgId = [0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
    // AlgorithmIdentifier: sha1DSA (1.2.840.10040.4.3), no parameters
    static readonly Byte[] _dsaAlgId = [0x30, 0x09, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x38, 0x04, 0x03];
    // AlgorithmIdentifier: sha256RSA (1.2.840.113549.1.1.11), NULL parameters
    static readonly Byte[] _rsaAlgId = [0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00];

    static Byte[] concat(params Byte[][] parts) {
        return parts.SelectMany(x => x).ToArray();
    }
    // SEQUENCE { parts... } built by the ASN.1 library
    static Byte[] sequence(params Byte[][] parts) {
        return Asn1Builder.Create(concat(parts)).GetEncoded();
    }
    // DER SEQUENCE { INTEGER r, INTEGER s } from unsigned big-endian components, DER sign octets are added by the library
    static Byte[] EncodeDer(Byte[] r, Byte[] s) {
        return Asn1Builder.Create().AddInteger(unsignedInteger(r)).AddInteger(unsignedInteger(s)).GetEncoded();
    }
    // IEEE P1363 (r || s) to DER
    static Byte[] EncodeDer(Byte[] p1363) {
        Int32 half = p1363.Length / 2;
        return EncodeDer(p1363.AsSpan(0, half).ToArray(), p1363.AsSpan(half).ToArray());
    }
    // BigInteger(Byte[]) is little-endian and signed: reverse and append a zero byte to keep the value positive
    static BigInteger unsignedInteger(Byte[] bigEndian) {
        return new BigInteger(Enumerable.Reverse(bigEndian).Concat(new Byte[] { 0 }).ToArray());
    }
    static Byte[] bitString(params Byte[] value) {
        return new Asn1BitString(value, 0).GetRawDataAsMemory().ToArray();
    }
    static Byte[] sha256(Byte[] data) {
        using var sha = SHA256.Create();
        return sha.ComputeHash(data);
    }

    [TestMethod]
    public void CtorThrowsOnNullArray() {
        // null array converts to an empty memory block
        Assert.ThrowsExactly<ArgumentException>(() => new SignedContentBlob((Byte[])null!, ContentBlobType.SignedBlob));
    }
    [TestMethod]
    public void CtorThrowsOnEmptyData() {
        Assert.ThrowsExactly<ArgumentException>(() => new SignedContentBlob(ReadOnlyMemory<Byte>.Empty, ContentBlobType.ToBeSignedBlob));
        Assert.ThrowsExactly<ArgumentException>(() => new SignedContentBlob(Array.Empty<Byte>(), ContentBlobType.SignedBlob));
    }
    [TestMethod]
    public void CtorThrowsOnUnknownBlobType() {
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new SignedContentBlob(_tbs, (ContentBlobType)42));
    }
    [TestMethod]
    public void ToBeSignedBlobExposesDataAndCannotBeEncoded() {
        var blob = new SignedContentBlob(_tbs, ContentBlobType.ToBeSignedBlob);

        Assert.AreEqual(ContentBlobType.ToBeSignedBlob, blob.BlobType);
        Assert.AreSequenceEqual(_tbs, blob.ToBeSignedData);
        Assert.ThrowsExactly<InvalidOperationException>(() => blob.Encode());
    }
    [TestMethod]
    public void CtorAcceptsSlicedMemory() {
        Byte[] buffer = concat([0xAA, 0xBB], _tbs, [0xCC]);
        var blob = new SignedContentBlob(buffer.AsMemory(2, _tbs.Length), ContentBlobType.ToBeSignedBlob);

        Assert.AreSequenceEqual(_tbs, blob.ToBeSignedData);
    }
    [TestMethod]
    public void ToBeSignedDataIsIsolatedFromSourceBuffer() {
        Byte[] source = (Byte[])_tbs.Clone();
        var blob = new SignedContentBlob(source, ContentBlobType.ToBeSignedBlob);

        Array.Clear(source, 0, source.Length);

        Assert.AreSequenceEqual(_tbs, blob.ToBeSignedData);
    }
    [TestMethod]
    public void HashSetsDigestAsSignatureAndMarksBlobSigned() {
        var blob = new SignedContentBlob(_tbs, ContentBlobType.ToBeSignedBlob);

        blob.Hash(_sha256);

        Assert.AreEqual(ContentBlobType.SignedBlob, blob.BlobType);
        Assert.AreEqual(0, blob.Signature.UnusedBits);
        // exactly one 'unused bits' octet in front of the digest
        Assert.AreSequenceEqual(sha256(_tbs), blob.Signature.Value);
        Assert.AreEqual(1 + 32, blob.Signature.GetRawData().Length - 2);
        // algorithm identifier is sha256 "no sign" with explicit NULL parameters
        Assert.AreEqual(AlgorithmOid.SHA256, blob.SignatureAlgorithm.AlgorithmId.Value);
        Assert.AreSequenceEqual(new Byte[] { 5, 0 }, blob.SignatureAlgorithm.Parameters);
    }
    [TestMethod]
    public void HashThrowsOnNullAlgorithm() {
        var blob = new SignedContentBlob(_tbs, ContentBlobType.ToBeSignedBlob);

        Assert.ThrowsExactly<ArgumentNullException>(() => blob.Hash(null!));
    }
    [TestMethod]
    public void HashedBlobEncodeDecodeRoundTrip() {
        var blob = new SignedContentBlob(_tbs, ContentBlobType.ToBeSignedBlob);
        blob.Hash(_sha256);

        Byte[] encoded = blob.Encode();
        var parsed = new SignedContentBlob(encoded, ContentBlobType.SignedBlob);

        Assert.AreEqual(ContentBlobType.SignedBlob, parsed.BlobType);
        Assert.AreSequenceEqual(_tbs, parsed.ToBeSignedData);
        Assert.AreEqual(blob.SignatureAlgorithm.AlgorithmId.Value, parsed.SignatureAlgorithm.AlgorithmId.Value);
        Assert.AreSequenceEqual(blob.Signature.Value, parsed.Signature.Value);
        Assert.AreSequenceEqual(encoded, parsed.Encode());
    }
    [TestMethod]
    public void DecodeReadsAllThreeParts() {
        Byte[] signature = [1, 2, 3, 4];
        Byte[] encoded = sequence(_tbs, _rsaAlgId, bitString(signature));

        var blob = new SignedContentBlob(encoded, ContentBlobType.SignedBlob);

        Assert.AreSequenceEqual(_tbs, blob.ToBeSignedData);
        Assert.AreEqual(AlgorithmOid.SHA256_RSA, blob.SignatureAlgorithm.AlgorithmId.Value);
        Assert.AreSequenceEqual(signature, blob.Signature.Value);
        Assert.AreSequenceEqual(encoded, blob.Encode());
    }
    [TestMethod]
    public void DecodeFromMemoryMatchesDecodeFromArray() {
        Byte[] encoded = sequence(_tbs, _rsaAlgId, bitString(1, 2, 3, 4));
        Byte[] buffer = concat([0xAA], encoded, [0xBB]);

        var blob = new SignedContentBlob(buffer.AsMemory(1, encoded.Length), ContentBlobType.SignedBlob);

        Assert.AreSequenceEqual(encoded, blob.Encode());
    }
    [TestMethod]
    public void DecodedBlobIsIsolatedFromSourceBuffer() {
        Byte[] encoded = sequence(_tbs, _rsaAlgId, bitString(1, 2, 3, 4));
        Byte[] source = (Byte[])encoded.Clone();
        var blob = new SignedContentBlob(source, ContentBlobType.SignedBlob);

        Array.Clear(source, 0, source.Length);

        Assert.AreSequenceEqual(encoded, blob.Encode());
    }
    [TestMethod]
    public void DecodeThrowsOnWrongOuterTag() {
        // OCTET STRING instead of SEQUENCE
        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new SignedContentBlob(new Byte[] { 0x04, 0x01, 0x00 }, ContentBlobType.SignedBlob));
    }
    [TestMethod]
    public void DecodeThrowsOnMissingSignature() {
        Byte[] encoded = sequence(_tbs, _rsaAlgId);

        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new SignedContentBlob(encoded, ContentBlobType.SignedBlob));
    }
    [TestMethod]
    public void DecodeThrowsOnWrongSignatureTag() {
        // OCTET STRING instead of BIT STRING
        Byte[] encoded = sequence(_tbs, _rsaAlgId, [0x04, 0x02, 0x01, 0x02]);

        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new SignedContentBlob(encoded, ContentBlobType.SignedBlob));
    }
    [TestMethod]
    public void DecodeThrowsOnTrailingElements() {
        Byte[] encoded = sequence(_tbs, _rsaAlgId, bitString(1, 2), [0x05, 0x00]);

        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new SignedContentBlob(encoded, ContentBlobType.SignedBlob));
    }
    [TestMethod]
    public void GetRawSignatureReturnsOpaqueValueForRsa() {
        Byte[] signature = [0x00, 0x01, 0x02, 0x03];
        var blob = new SignedContentBlob(sequence(_tbs, _rsaAlgId, bitString(signature)), ContentBlobType.SignedBlob);

        // RSA signature is not unwrapped, even if it starts with zero byte
        Assert.AreSequenceEqual(signature, blob.GetRawSignature());
    }
    [TestMethod]
    public void GetRawSignatureAlignsShortRsToFixedWidth() {
        // SEQUENCE { INTEGER 0x0080 (sign octet), INTEGER 0x05 }: both much shorter than a field element
        Byte[] rs = [0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x05];
        var blob = new SignedContentBlob(sequence(_tbs, _ecdsaAlgId, bitString(rs)), ContentBlobType.SignedBlob);

        Byte[] raw = blob.GetRawSignature();

        // smallest well-known size is 20 bytes per component
        Assert.AreEqual(40, raw.Length);
        Assert.AreEqual(0x80, raw[19]);
        Assert.AreEqual(0x05, raw[39]);
        Assert.AreEqual(2, raw.Count(x => x != 0));
    }
    [TestMethod]
    public void GetRawSignatureThrowsOnEmptyIntegerInEcdsaSignature() {
        // SEQUENCE { INTEGER (no content), INTEGER 5 }
        Byte[] rs = [0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x05];
        var blob = new SignedContentBlob(sequence(_tbs, _ecdsaAlgId, bitString(rs)), ContentBlobType.SignedBlob);

        Assert.ThrowsExactly<Asn1InvalidTagException>(() => blob.GetRawSignature());
    }
    [TestMethod]
    [DataRow("nistP256", 32)]
    [DataRow("nistP384", 48)]
    [DataRow("nistP521", 66)]
    public void GetRawSignatureOfShortRsVerifiesForEveryCurve(String curveName, Int32 size) {
        using var ecdsa = ECDsa.Create(ECCurve.CreateFromFriendlyName(curveName));
        // sign until r or s loses a leading zero octet (1 in 128 signatures for the sign octet or leading zero), then verify the alignment
        Boolean foundShort = false;
        for (Int32 i = 0; i < 4000 && !foundShort; i++) {
            Byte[] p1363 = ecdsa.SignData(_tbs, HashAlgorithmName.SHA256);
            Byte[] der = EncodeDer(p1363);
            var blob = new SignedContentBlob(sequence(_tbs, _ecdsaAlgId, bitString(der)), ContentBlobType.SignedBlob);

            Assert.AreSequenceEqual(p1363, blob.GetRawSignature());
            foundShort = p1363[0] == 0 || p1363[size] == 0;
        }
        Assert.IsTrue(foundShort, "no signature with a leading zero was produced");
    }
    [TestMethod]
    public void GetRawSignatureThrowsOnTrailingElementsInEcdsaSignature() {
        Byte[] rs = [0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03];
        var blob = new SignedContentBlob(sequence(_tbs, _ecdsaAlgId, bitString(rs)), ContentBlobType.SignedBlob);

        Assert.ThrowsExactly<Asn1InvalidTagException>(() => blob.GetRawSignature());
    }
    [TestMethod]
    public void GetRawSignatureThrowsOnNonIntegerInEcdsaSignature() {
        // SEQUENCE { OCTET STRING, INTEGER }
        Byte[] rs = [0x30, 0x06, 0x04, 0x01, 0x01, 0x02, 0x01, 0x02];
        var blob = new SignedContentBlob(sequence(_tbs, _ecdsaAlgId, bitString(rs)), ContentBlobType.SignedBlob);

        Assert.ThrowsExactly<Asn1InvalidTagException>(() => blob.GetRawSignature());
    }
    [TestMethod]
    public void GetRawSignatureThrowsOnMissingSInEcdsaSignature() {
        // SEQUENCE { INTEGER }
        Byte[] rs = [0x30, 0x03, 0x02, 0x01, 0x01];
        var blob = new SignedContentBlob(sequence(_tbs, _ecdsaAlgId, bitString(rs)), ContentBlobType.SignedBlob);

        Assert.ThrowsExactly<Asn1InvalidTagException>(() => blob.GetRawSignature());
    }
    [TestMethod]
    public void GetRawSignatureOfSignedEcdsaBlobMatchesRawSignature() {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var key = new ECDsaPrivateKey(ecdsa);
        using var signer = CryptSigner.CreateSigner(key, _sha256);
        var blob = new SignedContentBlob(_tbs, ContentBlobType.ToBeSignedBlob);

        blob.Sign(signer);
        var parsed = new SignedContentBlob(blob.Encode(), ContentBlobType.SignedBlob);

        Byte[] raw = parsed.GetRawSignature();
        Assert.AreEqual(64, raw.Length);
        Assert.IsTrue(ecdsa.VerifyData(_tbs, raw, HashAlgorithmName.SHA256));
    }
    [TestMethod]
    [DataRow("nistP256", "SHA256")]
    [DataRow("nistP384", "SHA384")]
    [DataRow("nistP521", "SHA512")]
    public void EcdsaCertificateBlobVerifiesWhenSignatureComponentIsShort(String curveName, String hashName) {
        // regression for Crypt32/pkix.net#124: a P-521 signature has a component shorter than 66 bytes about half of the time
        using var ecdsa = ECDsa.Create(ECCurve.CreateFromFriendlyName(curveName));
        var hash = new HashAlgorithmName(hashName);
        Int32 size = (ecdsa.KeySize + 7) / 8;
        Int32 shortCount = 0;
        for (Int32 i = 0; i < 300 && shortCount < 3; i++) {
            var req = new CertificateRequest("CN=test", ecdsa, hash);
            using X509Certificate2 cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            var blob = new SignedContentBlob(cert.RawData, ContentBlobType.SignedBlob);

            Byte[] raw = blob.GetRawSignature();
            Assert.AreEqual(size * 2, raw.Length);
            Assert.IsTrue(ecdsa.VerifyData(blob.ToBeSignedData, raw, hash), "GetRawSignature result does not verify");
            Assert.IsTrue(CryptSigner.VerifyData(blob, cert.PublicKey), "CryptSigner.VerifyData rejects a valid signature");
            Assert.IsTrue(cert.PublicKey.VerifySignature(blob));
            if (raw[0] == 0 || raw[size] == 0) { shortCount++; }
        }
        // P-256/P-384 produce a short component in about 1 of 128 signatures, so it can't be required there
        if (size == 66) {
            Assert.IsGreaterThan(0, shortCount, "no signature with a leading zero was produced");
        }
    }
    [TestMethod]
    public void GetRawSignatureAlignsShortRsForDsa() {
        // 160-bit Q: components are 20 bytes; r is 19 bytes (leading zero byte dropped by DER), s is 1 byte
        Byte[] r = Enumerable.Range(1, 19).Select(x => (Byte)x).ToArray();
        Byte[] rs = EncodeDer(r, [0x05]);
        var blob = new SignedContentBlob(sequence(_tbs, _dsaAlgId, bitString(rs)), ContentBlobType.SignedBlob);

        Byte[] raw = blob.GetRawSignature();

        Assert.AreEqual(40, raw.Length);
        Assert.AreSequenceEqual(concat([0], r), raw.Take(20).ToArray());
        Assert.AreEqual(0x05, raw[39]);
    }
    [TestMethod]
    [DataRow(1024, 20)]
    [DataRow(2048, 32)]
    public void DsaSignatureFromRealKeyVerifiesAfterRawConversion(Int32 keySize, Int32 qSize) {
#if NETFRAMEWORK
        using var dsa = new DSACng(keySize);
#else
        using var dsa = DSA.Create(keySize);
#endif
        // the hash must not be shorter than Q
        Byte[] hash = qSize == 20 ? SHA1.Create().ComputeHash(_tbs) : sha256(_tbs);
        for (Int32 i = 0; i < 300; i++) {
            Byte[] p1363 = dsa.CreateSignature(hash);
            Assert.AreEqual(qSize * 2, p1363.Length);
            var blob = new SignedContentBlob(sequence(_tbs, _dsaAlgId, bitString(EncodeDer(p1363))), ContentBlobType.SignedBlob);

            Byte[] raw = blob.GetRawSignature();

            Assert.AreSequenceEqual(p1363, raw);
            Assert.IsTrue(dsa.VerifySignature(hash, raw));
        }
    }
    [TestMethod]
    public void SignedRsaBlobVerifiesAfterRoundTrip() {
        using var rsa = RSA.Create(2048);
        using var key = new RsaPrivateKey(rsa);
        using var signer = CryptSigner.CreateSigner(key, _sha256);
        var blob = new SignedContentBlob(_tbs, ContentBlobType.ToBeSignedBlob);

        blob.Sign(signer);
        var parsed = new SignedContentBlob(blob.Encode(), ContentBlobType.SignedBlob);

        Assert.AreEqual(0, parsed.Signature.UnusedBits);
        Assert.IsTrue(rsa.VerifyData(_tbs, parsed.GetRawSignature(), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }
}