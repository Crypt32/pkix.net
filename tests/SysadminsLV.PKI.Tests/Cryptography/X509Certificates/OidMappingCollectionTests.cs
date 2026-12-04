using System;
using System.Security.Cryptography;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.PKI.Cryptography.X509Certificates;

namespace SysadminsLV.PKI.Tests.Cryptography.X509Certificates;

[TestClass]
public class OidMappingCollectionTests {
    // SEQUENCE { SEQUENCE { 1.2.3, 1.2.4 }, SEQUENCE { 1.2.5, 1.2.6 } }
    static readonly Byte[] _valid = [
        0x30, 0x14,
        0x30, 0x08, 0x06, 0x02, 0x2A, 0x03, 0x06, 0x02, 0x2A, 0x04,
        0x30, 0x08, 0x06, 0x02, 0x2A, 0x05, 0x06, 0x02, 0x2A, 0x06
    ];

    static OidMapping mapping(String issuer, String subject) {
        return new OidMapping(new Oid(issuer), new Oid(subject));
    }

    [TestMethod]
    public void EncodeExactBytes() {
        var collection = new OidMappingCollection { mapping("1.2.3", "1.2.4"), mapping("1.2.5", "1.2.6") };

        Assert.AreSequenceEqual(_valid, collection.Encode());
    }
    [TestMethod]
    public void EncodeEmptyThrows() {
        Assert.ThrowsExactly<InvalidOperationException>(() => new OidMappingCollection().Encode());
    }
    [TestMethod]
    public void NullElementsAreRejected() {
        Assert.ThrowsExactly<ArgumentNullException>(() => new OidMappingCollection().Add(null!));
        Assert.ThrowsExactly<ArgumentException>(() => new OidMappingCollection([mapping("1.2.3", "1.2.4"), null!]));
    }
    [TestMethod]
    public void DecodeValid() {
        var collection = new OidMappingCollection();
        collection.Decode(_valid);

        Assert.HasCount(2, collection);
        Assert.AreEqual("1.2.3", collection[0].IssuerDomainOid.Value);
        Assert.AreEqual("1.2.4", collection[0].SubjectDomainOid.Value);
        Assert.AreEqual("1.2.5", collection[1].IssuerDomainOid.Value);
        Assert.AreEqual("1.2.6", collection[1].SubjectDomainOid.Value);
    }
    [TestMethod]
    public void RoundTrip() {
        var source = new OidMappingCollection { mapping("1.3.6.1.4.1.311.21.53", "1.2.3.4.87") };
        var decoded = new OidMappingCollection();
        decoded.Decode(source.Encode());

        Assert.HasCount(1, decoded);
        Assert.AreSequenceEqual(source.Encode(), decoded.Encode());
    }
    [TestMethod]
    public void DecodeReplacesContent() {
        var collection = new OidMappingCollection { mapping("1.9.9", "1.9.8") };
        collection.Decode(_valid);

        Assert.HasCount(2, collection);
        Assert.AreEqual("1.2.3", collection[0].IssuerDomainOid.Value);
    }
    [TestMethod]
    [DataRow(new Byte[] { 0x31, 0x0A, 0x30, 0x08, 0x06, 0x02, 0x2A, 0x03, 0x06, 0x02, 0x2A, 0x04 }, DisplayName = "wrong outer tag")]
    [DataRow(new Byte[] { 0x30, 0x00 }, DisplayName = "empty sequence")]
    [DataRow(new Byte[] { 0x30, 0x0A, 0x30, 0x08, 0x06, 0x02, 0x2A, 0x03, 0x06, 0x02, 0x2A, 0x04, 0x00 }, DisplayName = "trailing byte")]
    [DataRow(new Byte[] { 0x30, 0x04, 0x06, 0x02, 0x2A, 0x03 }, DisplayName = "element is not a sequence")]
    [DataRow(new Byte[] { 0x30, 0x06, 0x30, 0x04, 0x06, 0x02, 0x2A, 0x03 }, DisplayName = "mapping with one OID")]
    [DataRow(new Byte[] { 0x30, 0x0A, 0x30, 0x08, 0x06, 0x02, 0x2A, 0x03, 0x06, 0x02, 0x2A }, DisplayName = "truncated")]
    [DataRow(new Byte[] { 0x30, 0x0A, 0x30, 0x08, 0x02, 0x02, 0x2A, 0x03, 0x06, 0x02, 0x2A, 0x04 }, DisplayName = "first is not OID")]
    public void DecodeInvalidStructure(Byte[] rawData) {
        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new OidMappingCollection().Decode(rawData));
    }
    [TestMethod]
    public void DecodeInvalidSecondElementDoesNotModifyCollection() {
        // second mapping has one OID only
        Byte[] bad = [
            0x30, 0x10,
            0x30, 0x08, 0x06, 0x02, 0x2A, 0x03, 0x06, 0x02, 0x2A, 0x04,
            0x30, 0x04, 0x06, 0x02, 0x2A, 0x05
        ];
        var collection = new OidMappingCollection { mapping("1.9.9", "1.9.8") };

        Assert.ThrowsExactly<Asn1InvalidTagException>(() => collection.Decode(bad));
        Assert.HasCount(1, collection);
        Assert.AreEqual("1.9.9", collection[0].IssuerDomainOid.Value);
    }
    [TestMethod]
    public void DecodeEmptyThrows() {
        Assert.ThrowsExactly<ArgumentException>(() => new OidMappingCollection().Decode(Array.Empty<Byte>()));
        Assert.ThrowsExactly<ArgumentException>(() => new OidMappingCollection().Decode((Byte[])null!));
    }
    [TestMethod]
    public void SourceArrayMutationDoesNotAffectCollection() {
        Byte[] data = (Byte[])_valid.Clone();
        var collection = new OidMappingCollection();
        collection.Decode(data);
        Array.Clear(data, 0, data.Length);

        Assert.AreSequenceEqual(_valid, collection.Encode());
    }
}