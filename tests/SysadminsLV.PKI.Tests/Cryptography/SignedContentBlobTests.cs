using System;
using System.Linq;
using System.Security.Cryptography;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.PKI.Cryptography;

namespace SysadminsLV.PKI.Tests.Cryptography;

[TestClass]
public class SignedContentBlobTests {
    static readonly Byte[] _tbs = [0x30, 0x03, 0x02, 0x01, 0x05];
    static readonly Oid _sha256 = new(AlgorithmOid.SHA256);
    // AlgorithmIdentifier: sha256ECDSA (1.2.840.10045.4.3.2), no parameters
    static readonly Byte[] _ecdsaAlgId = [0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
    // AlgorithmIdentifier: sha256RSA (1.2.840.113549.1.1.11), NULL parameters
    static readonly Byte[] _rsaAlgId = [0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00];

    static Byte[] concat(params Byte[][] parts) {
        return parts.SelectMany(x => x).ToArray();
    }
    static Byte[] sequence(params Byte[][] parts) {
        Byte[] body = concat(parts);
        Assert.IsTrue(body.Length < 128, "Test helper supports short-form lengths only.");
        return concat([0x30, (Byte)body.Length], body);
    }
    static Byte[] bitString(params Byte[] value) {
        return concat([0x03, (Byte)(value.Length + 1), 0x00], value);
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
    public void GetRawSignatureConcatenatesRsForEcdsaAndStripsLeadingZeros() {
        // SEQUENCE { INTEGER 0x0080 (padded to keep it positive), INTEGER 0x05 }
        Byte[] rs = [0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x05];
        var blob = new SignedContentBlob(sequence(_tbs, _ecdsaAlgId, bitString(rs)), ContentBlobType.SignedBlob);

        Assert.AreSequenceEqual(new Byte[] { 0x80, 0x05 }, blob.GetRawSignature());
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