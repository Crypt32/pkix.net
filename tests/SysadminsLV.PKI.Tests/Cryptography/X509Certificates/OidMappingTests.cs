using System;
using System.Security.Cryptography;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.PKI.Cryptography.X509Certificates;

namespace SysadminsLV.PKI.Tests.Cryptography.X509Certificates;

[TestClass]
public class OidMappingTests {
    // SEQUENCE { OID 1.2.3, OID 1.2.4 }
    static readonly Byte[] _valid = [0x30, 0x08, 0x06, 0x02, 0x2A, 0x03, 0x06, 0x02, 0x2A, 0x04];

    [TestMethod]
    public void DecodeValid() {
        var mapping = new OidMapping(_valid);

        Assert.AreEqual("1.2.3", mapping.IssuerDomainOid.Value);
        Assert.AreEqual("1.2.4", mapping.SubjectDomainOid.Value);
    }
    [TestMethod]
    public void DecodeFromMemory() {
        var mapping = new OidMapping(new ReadOnlyMemory<Byte>(_valid));

        Assert.AreEqual("1.2.3", mapping.IssuerDomainOid.Value);
        Assert.AreEqual("1.2.4", mapping.SubjectDomainOid.Value);
    }
    [TestMethod]
    [DataRow(new Byte[] { 0x31, 0x08, 0x06, 0x02, 0x2A, 0x03, 0x06, 0x02, 0x2A, 0x04 }, DisplayName = "wrong outer tag")]
    [DataRow(new Byte[] { 0x30, 0x00 }, DisplayName = "empty sequence")]
    [DataRow(new Byte[] { 0x30, 0x04, 0x06, 0x02, 0x2A, 0x03 }, DisplayName = "one OID")]
    [DataRow(new Byte[] { 0x30, 0x0C, 0x06, 0x02, 0x2A, 0x03, 0x06, 0x02, 0x2A, 0x04, 0x06, 0x02, 0x2A, 0x05 }, DisplayName = "three OIDs")]
    [DataRow(new Byte[] { 0x30, 0x08, 0x02, 0x02, 0x2A, 0x03, 0x06, 0x02, 0x2A, 0x04 }, DisplayName = "first is not OID")]
    [DataRow(new Byte[] { 0x30, 0x08, 0x06, 0x02, 0x2A, 0x03, 0x02, 0x02, 0x2A, 0x04 }, DisplayName = "second is not OID")]
    [DataRow(new Byte[] { 0x30, 0x04, 0x06, 0x00, 0x06, 0x00 }, DisplayName = "empty OID content")]
    [DataRow(new Byte[] { 0x30, 0x08, 0x06, 0x02, 0x2A, 0x03, 0x06, 0x02, 0x2A, 0x04, 0x00 }, DisplayName = "trailing byte")]
    [DataRow(new Byte[] { 0x30, 0x08, 0x06, 0x02, 0x2A, 0x03, 0x06, 0x02, 0x2A }, DisplayName = "truncated")]
    [DataRow(new Byte[] { 0x06, 0x02, 0x2A, 0x03 }, DisplayName = "not a sequence")]
    [DataRow(new Byte[] { 0x30, 0x08, 0x06, 0x02, 0x2A, 0x83, 0x06, 0x02, 0x2A, 0x04 }, DisplayName = "unterminated arc")]
    public void DecodeInvalidStructure(Byte[] rawData) {
        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new OidMapping(rawData));
    }
    [TestMethod]
    public void DecodeEmptyThrows() {
        Assert.ThrowsExactly<ArgumentException>(() => new OidMapping(Array.Empty<Byte>()));
        Assert.ThrowsExactly<ArgumentException>(() => new OidMapping(ReadOnlyMemory<Byte>.Empty));
        Assert.ThrowsExactly<ArgumentException>(() => new OidMapping((Byte[])null!));
    }
    [TestMethod]
    public void SourceArrayMutationDoesNotAffectObject() {
        Byte[] data = (Byte[])_valid.Clone();
        var mapping = new OidMapping(data);
        Array.Clear(data, 0, data.Length);

        Assert.AreEqual("1.2.3", mapping.IssuerDomainOid.Value);
        Assert.AreSequenceEqual(_valid, mapping.Encode());
    }
    [TestMethod]
    public void ReturnedOidMutationDoesNotAffectObject() {
        var mapping = new OidMapping(new Oid("1.2.3"), new Oid("1.2.4"));
        mapping.IssuerDomainOid.FriendlyName = "changed";

        Assert.AreNotEqual("changed", mapping.IssuerDomainOid.FriendlyName);
        Assert.AreEqual("1.2.3", mapping.IssuerDomainOid.Value);
    }
    [TestMethod]
    public void EncodeExactBytes() {
        var mapping = new OidMapping(new Oid("1.2.3"), new Oid("1.2.4"));

        Assert.AreSequenceEqual(_valid, mapping.Encode());
    }
    [TestMethod]
    public void EncodeLongOidExactBytes() {
        // 1.3.6.1.4.1.311.21.53 -> 2B 06 01 04 01 82 37 15 35 (9 bytes); 1.2.3.4.87 -> 2A 03 04 57 (4 bytes)
        var mapping = new OidMapping(new Oid("1.3.6.1.4.1.311.21.53"), new Oid("1.2.3.4.87"));
        Byte[] expected = [0x30, 0x11, 0x06, 0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x15, 0x35, 0x06, 0x04, 0x2A, 0x03, 0x04, 0x57];

        Assert.AreSequenceEqual(expected, mapping.Encode());
    }
    [TestMethod]
    public void RoundTrip() {
        var mapping = new OidMapping(new Oid("1.3.6.1.4.1.311.21.53"), new Oid("1.2.3.4.87"));
        var decoded = new OidMapping(mapping.Encode());

        Assert.AreEqual("1.3.6.1.4.1.311.21.53", decoded.IssuerDomainOid.Value);
        Assert.AreEqual("1.2.3.4.87", decoded.SubjectDomainOid.Value);
    }
    [TestMethod]
    public void CtorNullArguments() {
        var ex1 = Assert.ThrowsExactly<ArgumentNullException>(() => new OidMapping(null!, new Oid("1.2.3")));
        Assert.AreEqual("issuerOid", ex1.ParamName);
        var ex2 = Assert.ThrowsExactly<ArgumentNullException>(() => new OidMapping(new Oid("1.2.3"), null!));
        Assert.AreEqual("subjectOid", ex2.ParamName);
    }
    [TestMethod]
    public void CtorEmptyOidThrows() {
        var ex1 = Assert.ThrowsExactly<ArgumentException>(() => new OidMapping(new Oid(), new Oid("1.2.3")));
        Assert.AreEqual("issuerOid", ex1.ParamName);
        var ex2 = Assert.ThrowsExactly<ArgumentException>(() => new OidMapping(new Oid("1.2.3"), new Oid()));
        Assert.AreEqual("subjectOid", ex2.ParamName);
    }
    [TestMethod]
    [DataRow("1")]
    [DataRow("1.")]
    [DataRow("abc")]
    [DataRow("1.2.-3")]
    [DataRow("3.2.1")]
    public void CtorInvalidOidSyntaxThrows(String value) {
        // syntax is checked in ctor, not later in Encode()
        Assert.ThrowsExactly<ArgumentException>(() => new OidMapping(new Oid(value, "x"), new Oid("1.2.3")));
        Assert.ThrowsExactly<ArgumentException>(() => new OidMapping(new Oid("1.2.3"), new Oid(value, "x")));
    }
    [TestMethod]
    public void FormatSingleAndMultiline() {
        var mapping = new OidMapping(new Oid("1.2.3"), new Oid("1.2.4"));

        Assert.AreEqual("Issuer Domain=1.2.3, Subject Domain=1.2.4", mapping.Format(false));
        Assert.AreEqual("Issuer Domain=1.2.3\r\nSubject Domain=1.2.4", mapping.Format(true));
    }
}