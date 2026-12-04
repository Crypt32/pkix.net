using System;
using System.Security.Cryptography;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.PKI.Cryptography;

namespace SysadminsLV.PKI.Tests.Cryptography;

[TestClass]
public class AlgorithmIdentifierTests {
    // sha256RSA (1.2.840.113549.1.1.11) with NULL parameters
    static readonly Byte[] _rsaWithNull = [0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00];
    // sha256ECDSA (1.2.840.10045.4.3.2), no parameters
    static readonly Byte[] _ecdsaNoParams = [0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];

    static Byte[] withBytes(Byte[] prefix, params Byte[] suffix) {
        Byte[] result = new Byte[prefix.Length + suffix.Length];
        Buffer.BlockCopy(prefix, 0, result, 0, prefix.Length);
        Buffer.BlockCopy(suffix, 0, result, prefix.Length, suffix.Length);
        return result;
    }

    [TestMethod]
    public void CtorThrowsOnNullArray() {
        // null array converts to an empty memory block
        Assert.ThrowsExactly<ArgumentException>(() => new AlgorithmIdentifier((Byte[])null!));
    }
    [TestMethod]
    public void CtorThrowsOnEmptyData() {
        Assert.ThrowsExactly<ArgumentException>(() => new AlgorithmIdentifier(Array.Empty<Byte>()));
        Assert.ThrowsExactly<ArgumentException>(() => new AlgorithmIdentifier(ReadOnlyMemory<Byte>.Empty));
    }
    [TestMethod]
    public void CtorThrowsOnNullOid() {
        Assert.ThrowsExactly<ArgumentNullException>(() => new AlgorithmIdentifier(null!, null));
    }
    [TestMethod]
    public void DecodeWithNullParameters() {
        var algId = new AlgorithmIdentifier(_rsaWithNull);

        Assert.AreEqual(AlgorithmOid.SHA256_RSA, algId.AlgorithmId.Value);
        Assert.AreSequenceEqual(new Byte[] { 5, 0 }, algId.Parameters);
        Assert.AreSequenceEqual(_rsaWithNull, algId.RawData);
    }
    [TestMethod]
    public void DecodeWithoutParameters() {
        var algId = new AlgorithmIdentifier(_ecdsaNoParams);

        Assert.AreEqual(AlgorithmOid.SHA256_ECDSA, algId.AlgorithmId.Value);
        Assert.IsNull(algId.Parameters);
        Assert.AreSequenceEqual(_ecdsaNoParams, algId.RawData);
    }
    [TestMethod]
    public void DecodeWithExplicitParameters() {
        // parameters are kept as a complete ASN.1 element, including its tag and length
        Byte[] encoded = [0x30, 0x0D, 0x06, 0x03, 0x2A, 0x03, 0x04, 0x04, 0x06, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
        encoded[1] = (Byte)(encoded.Length - 2);

        var algId = new AlgorithmIdentifier(encoded);

        Assert.AreEqual("1.2.3.4", algId.AlgorithmId.Value);
        Assert.AreSequenceEqual(new Byte[] { 0x04, 0x06, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 }, algId.Parameters);
    }
    [TestMethod]
    public void DecodeFromMemoryMatchesDecodeFromArray() {
        var fromArray = new AlgorithmIdentifier(_rsaWithNull);
        var fromMemory = new AlgorithmIdentifier(_rsaWithNull.AsMemory());

        Assert.AreEqual(fromArray.AlgorithmId.Value, fromMemory.AlgorithmId.Value);
        Assert.AreSequenceEqual(fromArray.Parameters, fromMemory.Parameters);
        Assert.AreSequenceEqual(fromArray.RawData, fromMemory.RawData);
    }
    [TestMethod]
    public void DecodeFromSlicedMemory() {
        Byte[] buffer = withBytes([0xAA, 0xBB], _rsaWithNull);

        var algId = new AlgorithmIdentifier(buffer.AsMemory(2, _rsaWithNull.Length));

        Assert.AreEqual(AlgorithmOid.SHA256_RSA, algId.AlgorithmId.Value);
        Assert.AreSequenceEqual(_rsaWithNull, algId.RawData);
    }
    [TestMethod]
    public void DecodedObjectIsIsolatedFromSourceBuffer() {
        Byte[] source = (Byte[])_rsaWithNull.Clone();
        var algId = new AlgorithmIdentifier(source);

        Array.Clear(source, 0, source.Length);

        Assert.AreEqual(AlgorithmOid.SHA256_RSA, algId.AlgorithmId.Value);
        Assert.AreSequenceEqual(new Byte[] { 5, 0 }, algId.Parameters);
        Assert.AreSequenceEqual(_rsaWithNull, algId.RawData);
    }
    [TestMethod]
    public void DecodeThrowsOnWrongOuterTag() {
        // OCTET STRING instead of SEQUENCE
        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new AlgorithmIdentifier(new Byte[] { 0x04, 0x01, 0x00 }));
    }
    [TestMethod]
    public void DecodeThrowsOnMissingOid() {
        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new AlgorithmIdentifier(new Byte[] { 0x30, 0x00 }));
    }
    [TestMethod]
    public void DecodeThrowsWhenFirstElementIsNotOid() {
        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new AlgorithmIdentifier(new Byte[] { 0x30, 0x02, 0x05, 0x00 }));
    }
    [TestMethod]
    public void DecodeThrowsOnTrailingElement() {
        // SEQUENCE { OID, NULL, NULL }
        Byte[] encoded = withBytes(_rsaWithNull, 0x05, 0x00);
        encoded[1] += 2;

        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new AlgorithmIdentifier(encoded));
    }
    [TestMethod]
    public void EncodeWithNullParametersWritesNoParameters() {
        var algId = new AlgorithmIdentifier(new Oid(AlgorithmOid.SHA256_ECDSA), null);

        Assert.IsNull(algId.Parameters);
        Assert.AreSequenceEqual(_ecdsaNoParams, algId.RawData);
    }
    [TestMethod]
    public void EncodeWithEmptyParametersWritesNoParameters() {
        var algId = new AlgorithmIdentifier(new Oid(AlgorithmOid.SHA256_ECDSA), []);

        Assert.IsNull(algId.Parameters);
        Assert.AreSequenceEqual(_ecdsaNoParams, algId.RawData);
    }
    [TestMethod]
    public void EncodeWithRsaOidAndNoParametersDoesNotWriteNull() {
        // ASN.1 NULL is never implied, caller must request it with [5, 0]
        Byte[] expected = [0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];

        Assert.AreSequenceEqual(expected, new AlgorithmIdentifier(new Oid(AlgorithmOid.SHA256_RSA), null).RawData);
        Assert.AreSequenceEqual(expected, new AlgorithmIdentifier(new Oid(AlgorithmOid.SHA256_RSA), []).RawData);
    }
    [TestMethod]
    public void EncodeAcceptsAnyCompleteElementAsParameters() {
        Byte[][] valid = [
            [0x04, 0x02, 0x01, 0x02],                                           // OCTET STRING
            [0x30, 0x03, 0x02, 0x01, 0x05],                                     // SEQUENCE
            [0x04, 0x00],                                                       // zero-length element
            [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07],       // OBJECT IDENTIFIER (prime256v1)
            // parameters are ANY: tag class is not restricted, only the structure must be valid
            [0xA0, 0x03, 0x02, 0x01, 0x05],                                     // context-specific [0], constructed
            [0x80, 0x01, 0x00],                                                 // context-specific [0], primitive
            [0x41, 0x01, 0x00],                                                 // application [1], primitive
            [0x30, 0x06, 0xA1, 0x04, 0x30, 0x02, 0x05, 0x00]                    // nested explicit tagging
        ];
        foreach (Byte[] parameters in valid) {
            var algId = new AlgorithmIdentifier(new Oid(AlgorithmOid.SHA256_RSA), parameters);

            Assert.AreSequenceEqual(parameters, algId.Parameters);
        }
    }
    [TestMethod]
    public void OidParametersRoundTrip() {
        // id-ecPublicKey with named curve OID as parameters
        Byte[] curve = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
        var original = new AlgorithmIdentifier(new Oid(AlgorithmOid.ECC), curve);

        var parsed = new AlgorithmIdentifier(original.RawData);

        Assert.AreSequenceEqual(curve, parsed.Parameters);
        Assert.AreSequenceEqual(original.RawData, parsed.RawData);
    }
    [TestMethod]
    public void EncodeThrowsOnInvalidParameters() {
        Byte[][] invalid = [
            [0x05],                         // tag without length
            [0x04, 0x05, 0x01],             // declared length exceeds the data
            [0x05, 0x00, 0x05, 0x00],       // two elements
            [0x05, 0x00, 0xFF],             // trailing garbage
            [0x01, 0x02, 0x03],             // arbitrary bytes
            [0x30, 0x03, 0x02, 0x05, 0x00]  // inner element overruns its container
        ];
        foreach (Byte[] parameters in invalid) {
            Assert.ThrowsExactly<ArgumentException>(
                () => new AlgorithmIdentifier(new Oid(AlgorithmOid.SHA256_RSA), parameters),
                BitConverter.ToString(parameters));
        }
    }
    [TestMethod]
    public void ParametersAreCopiedFromSourceArray() {
        Byte[] parameters = [5, 0];
        var algId = new AlgorithmIdentifier(new Oid(AlgorithmOid.SHA256_RSA), parameters);

        parameters[0] = 0xFF;

        Assert.AreSequenceEqual(new Byte[] { 5, 0 }, algId.Parameters);
        Assert.AreSequenceEqual(_rsaWithNull, algId.RawData);
    }
    [TestMethod]
    public void ToStringShowsNullOnlyForExplicitNullParameters() {
        String withNull = new AlgorithmIdentifier(_rsaWithNull).ToString();
        String without = new AlgorithmIdentifier(_ecdsaNoParams).ToString();

        StringAssert.Contains(withNull, "Algorithm Parameters: NULL");
        Assert.IsFalse(without.Contains("NULL"));
    }
    [TestMethod]
    public void EncodeWithExplicitParameters() {
        var algId = new AlgorithmIdentifier(new Oid(AlgorithmOid.SHA256_RSA), [5, 0]);

        Assert.AreSequenceEqual(_rsaWithNull, algId.RawData);
    }
    [TestMethod]
    public void EncodedObjectRoundTrips() {
        var original = new AlgorithmIdentifier(new Oid(AlgorithmOid.SHA256_RSA), []);
        var parsed = new AlgorithmIdentifier(original.RawData);

        Assert.AreEqual(original.AlgorithmId.Value, parsed.AlgorithmId.Value);
        Assert.AreSequenceEqual(original.Parameters, parsed.Parameters);
        Assert.AreSequenceEqual(original.RawData, parsed.RawData);
    }
}