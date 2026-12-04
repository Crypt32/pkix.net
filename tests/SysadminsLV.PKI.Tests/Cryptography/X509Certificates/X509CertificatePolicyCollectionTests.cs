using System;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.PKI.Cryptography.X509Certificates;

namespace SysadminsLV.PKI.Tests.Cryptography.X509Certificates;

[TestClass]
public class X509CertificatePolicyCollectionTests {
    // 2.5.29.32.0 and 1.2.3.4
    static readonly Byte[] _anyPolicy = [0x30, 0x06, 0x06, 0x04, 0x55, 0x1D, 0x20, 0x00];
    static readonly Byte[] _second = [0x30, 0x05, 0x06, 0x03, 0x2A, 0x03, 0x04];
    static readonly Byte[] _both = [0x30, (Byte)(_anyPolicy.Length + _second.Length), .. _anyPolicy, .. _second];

    [TestMethod]
    public void EncodeProducesExactBytes() {
        var collection = new X509CertificatePolicyCollection([new X509CertificatePolicy("2.5.29.32.0"), new X509CertificatePolicy("1.2.3.4")]);

        Assert.AreSequenceEqual(_both, collection.Encode());
    }
    [TestMethod]
    public void EncodeEmptyThrows() {
        Assert.ThrowsExactly<InvalidOperationException>(() => new X509CertificatePolicyCollection().Encode());
    }
    [TestMethod]
    public void EncodeNullElementThrows() {
        var collection = new X509CertificatePolicyCollection([new X509CertificatePolicy("1.2.3"), null!]);

        Assert.ThrowsExactly<InvalidOperationException>(() => collection.Encode());
    }
    [TestMethod]
    public void AddKeepsDuplicateOid() {
        // uniqueness is enforced by the certificate policies extension when it is created, not by the collection
        var collection = new X509CertificatePolicyCollection();

        collection.Add(new X509CertificatePolicy("1.2.3"));
        collection.Add(new X509CertificatePolicy("1.2.3"));

        Assert.HasCount(2, collection);
    }
    [TestMethod]
    public void AddNullThrows() {
        Assert.ThrowsExactly<ArgumentNullException>(() => new X509CertificatePolicyCollection().Add(null!));
    }
    [TestMethod]
    public void DecodeValid() {
        var collection = new X509CertificatePolicyCollection();

        collection.Decode(_both);

        Assert.HasCount(2, collection);
        Assert.AreEqual("2.5.29.32.0", collection[0].PolicyOid.Value);
        Assert.AreEqual("1.2.3.4", collection[1].PolicyOid.Value);
        Assert.AreSequenceEqual(_both, collection.Encode());
    }
    [TestMethod]
    public void DecodeKeepsDuplicatesLeniently() {
        Byte[] data = [0x30, 0x10, .. _anyPolicy, .. _anyPolicy];
        var collection = new X509CertificatePolicyCollection();

        collection.Decode(data);

        Assert.HasCount(2, collection);
    }
    [TestMethod]
    public void DecodeReplacesContent() {
        var collection = new X509CertificatePolicyCollection([new X509CertificatePolicy("1.9.9")]);

        collection.Decode(_both);

        Assert.HasCount(2, collection);
    }
    [TestMethod]
    public void DecodeFailureLeavesCollectionUnchanged() {
        var collection = new X509CertificatePolicyCollection([new X509CertificatePolicy("1.9.9")]);
        // second item is not a SEQUENCE
        Byte[] bad = [0x30, 0x0A, .. _anyPolicy, 0x05, 0x00];

        Assert.ThrowsExactly<Asn1InvalidTagException>(() => collection.Decode(bad));

        Assert.HasCount(1, collection);
        Assert.AreEqual("1.9.9", collection[0].PolicyOid.Value);
    }
    [TestMethod]
    public void DecodeEmptyThrowsArgumentException() {
        Assert.ThrowsExactly<ArgumentException>(() => new X509CertificatePolicyCollection().Decode(ReadOnlyMemory<Byte>.Empty));
        Assert.ThrowsExactly<ArgumentException>(() => new X509CertificatePolicyCollection().Decode((Byte[])null!));
    }
    [TestMethod]
    [DataRow(new Byte[] { 0x30, 0x00 }, DisplayName = "empty sequence")]
    [DataRow(new Byte[] { 0x31, 0x08, 0x30, 0x06, 0x06, 0x04, 0x55, 0x1D, 0x20, 0x00 }, DisplayName = "wrong outer tag")]
    [DataRow(new Byte[] { 0x30, 0x08, 0x30, 0x06, 0x06, 0x04, 0x55, 0x1D, 0x20, 0x00, 0x00 }, DisplayName = "trailing byte")]
    [DataRow(new Byte[] { 0x30, 0x20, 0x30, 0x06, 0x06, 0x04, 0x55, 0x1D, 0x20, 0x00 }, DisplayName = "length overruns")]
    [DataRow(new Byte[] { 0x30, 0x04, 0x30, 0x02, 0x05, 0x00 }, DisplayName = "item without OID")]
    public void DecodeRejectsInvalidStructure(Byte[] data) {
        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new X509CertificatePolicyCollection().Decode(data));
    }
    [TestMethod]
    public void IndexerFindsByValueAndMissingIsNull() {
        var collection = new X509CertificatePolicyCollection([new X509CertificatePolicy("1.2.3.4")]);

        Assert.IsNotNull(collection["1.2.3.4"]);
        Assert.IsNull(collection["1.2.3.5"]);
    }
}
