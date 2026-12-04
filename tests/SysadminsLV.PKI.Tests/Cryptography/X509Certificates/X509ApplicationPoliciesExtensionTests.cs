using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.PKI.Cryptography.X509Certificates;

namespace SysadminsLV.PKI.Tests.Cryptography.X509Certificates;

[TestClass]
public class X509ApplicationPoliciesExtensionTests {
    // 1.3.6.1.5.5.7.3.1 and 1.2.3.4
    static readonly Byte[] _serverAuth = [0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
    static readonly Byte[] _second = [0x30, 0x05, 0x06, 0x03, 0x2A, 0x03, 0x04];
    static readonly Byte[] _both = [0x30, (Byte)(_serverAuth.Length + _second.Length), .. _serverAuth, .. _second];

    static OidCollection oids(params String[] values) {
        var collection = new OidCollection();
        foreach (String value in values) {
            collection.Add(new Oid(value));
        }

        return collection;
    }

    [TestMethod]
    public void CreateProducesExactBytes() {
        var ext = new X509ApplicationPoliciesExtension(oids("1.3.6.1.5.5.7.3.1", "1.2.3.4"), false);

        Assert.AreSequenceEqual(_both, ext.RawData);
        Assert.AreEqual(X509ExtensionOid.ApplicationPolicies, ext.Oid!.Value);
    }
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void CreateKeepsCriticalFlag(Boolean critical) {
        Assert.AreEqual(critical, new X509ApplicationPoliciesExtension(oids("1.2.3.4"), critical).Critical);
    }
    [TestMethod]
    public void CreateKeepsOrder() {
        var ext = new X509ApplicationPoliciesExtension(oids("1.2.3.4", "1.3.6.1.5.5.7.3.1"), false);

        Assert.AreEqual("1.2.3.4", ext.ApplicationPolicies[0].Value);
        Assert.AreEqual("1.3.6.1.5.5.7.3.1", ext.ApplicationPolicies[1].Value);
    }
    [TestMethod]
    public void CreateCopiesCollection() {
        OidCollection source = oids("1.3.6.1.5.5.7.3.1", "1.2.3.4");
        var ext = new X509ApplicationPoliciesExtension(source, false);

        source.Add(new Oid("1.9.9"));

        Assert.HasCount(2, ext.ApplicationPolicies);
        Assert.AreSequenceEqual(_both, ext.RawData);
    }
    [TestMethod]
    public void ApplicationPoliciesReturnsNewObjects() {
        var ext = new X509ApplicationPoliciesExtension(oids("1.2.3.4"), false);

        OidCollection first = ext.ApplicationPolicies;
        first.Add(new Oid("1.9.9"));

        Assert.HasCount(1, ext.ApplicationPolicies);
        Assert.AreNotSame(ext.ApplicationPolicies[0], ext.ApplicationPolicies[0]);
    }
    [TestMethod]
    public void CreateRejectsNull() {
        Assert.ThrowsExactly<ArgumentNullException>(() => new X509ApplicationPoliciesExtension((OidCollection)null!, false));
    }
    [TestMethod]
    public void CreateRejectsEmpty() {
        Assert.ThrowsExactly<ArgumentException>(() => new X509ApplicationPoliciesExtension(new OidCollection(), false));
    }
    [TestMethod]
    public void CreateRejectsEmptyOidValue() {
        var collection = new OidCollection { new Oid("1.2.3.4"), new Oid() };

        Assert.ThrowsExactly<ArgumentException>(() => new X509ApplicationPoliciesExtension(collection, false));
    }
    [TestMethod]
    [DataRow("1")]
    [DataRow("3.1")]
    [DataRow("1.40")]
    public void CreateRejectsMalformedOid(String value) {
        // Oid ctor on net472 may validate or not, so skip when the framework refuses it first
        OidCollection collection;
        try {
            collection = oids(value);
        } catch (CryptographicException) {
            return;
        }

        Assert.ThrowsExactly<ArgumentException>(() => new X509ApplicationPoliciesExtension(collection, false));
    }
    [TestMethod]
    public void CreateKeepsDuplicatedOid() {
        var ext = new X509ApplicationPoliciesExtension(oids("1.2.3.4", "1.2.3.4"), false);

        Assert.HasCount(2, ext.ApplicationPolicies);
        Byte[] expected = [0x30, 0x0E, .. _second, .. _second];
        Assert.AreSequenceEqual(expected, ext.RawData);
    }

    [TestMethod]
    public void DecodeFromBytes() {
        var ext = new X509ApplicationPoliciesExtension(_both, true);

        Assert.IsTrue(ext.Critical);
        Assert.HasCount(2, ext.ApplicationPolicies);
        Assert.AreEqual("1.3.6.1.5.5.7.3.1", ext.ApplicationPolicies[0].Value);
        Assert.AreEqual("1.2.3.4", ext.ApplicationPolicies[1].Value);
        Assert.AreSequenceEqual(_both, ext.RawData);
    }
    [TestMethod]
    public void DecodeFromAsnEncodedData() {
        var ext = new X509ApplicationPoliciesExtension(new AsnEncodedData(_both), false);

        Assert.IsFalse(ext.Critical);
        Assert.HasCount(2, ext.ApplicationPolicies);
    }
    [TestMethod]
    public void DecodeCopiesInput() {
        Byte[] data = [.. _both];
        var ext = new X509ApplicationPoliciesExtension(data, false);

        Array.Clear(data, 0, data.Length);

        Assert.AreSequenceEqual(_both, ext.RawData);
    }
    [TestMethod]
    public void DecodeKeepsDuplicatesLeniently() {
        Byte[] data = [0x30, 0x18, .. _serverAuth, .. _serverAuth];

        Assert.HasCount(2, new X509ApplicationPoliciesExtension(data, false).ApplicationPolicies);
    }
    [TestMethod]
    public void DecodeIgnoresQualifiers() {
        // ApplicationPolicy { OID 1.2.3.4, SEQUENCE { } }
        Byte[] data = [0x30, 0x09, 0x30, 0x07, 0x06, 0x03, 0x2A, 0x03, 0x04, 0x30, 0x00];

        var ext = new X509ApplicationPoliciesExtension(data, false);

        Assert.HasCount(1, ext.ApplicationPolicies);
        Assert.AreEqual("1.2.3.4", ext.ApplicationPolicies[0].Value);
        // raw data stays as received
        Assert.AreSequenceEqual(data, ext.RawData);
    }
    [TestMethod]
    public void DecodeNullAsnEncodedDataThrows() {
        Assert.ThrowsExactly<ArgumentNullException>(() => new X509ApplicationPoliciesExtension((AsnEncodedData)null!, false));
    }
    [TestMethod]
    public void DecodeEmptyThrowsArgumentException() {
        Assert.ThrowsExactly<ArgumentException>(() => new X509ApplicationPoliciesExtension(ReadOnlyMemory<Byte>.Empty, false));
        Assert.ThrowsExactly<ArgumentException>(() => new X509ApplicationPoliciesExtension((Byte[])null!, false));
    }
    [TestMethod]
    [DataRow(new Byte[] { 0x30, 0x00 }, DisplayName = "empty sequence")]
    [DataRow(new Byte[] { 0x31, 0x05, 0x30, 0x03, 0x06, 0x01, 0x2A }, DisplayName = "wrong outer tag")]
    [DataRow(new Byte[] { 0x30, 0x05, 0x30, 0x03, 0x06, 0x01, 0x2A, 0x00 }, DisplayName = "trailing byte")]
    [DataRow(new Byte[] { 0x30, 0x20, 0x30, 0x03, 0x06, 0x01, 0x2A }, DisplayName = "length overruns")]
    [DataRow(new Byte[] { 0x30, 0x03, 0x06, 0x01, 0x2A }, DisplayName = "bare OID, not wrapped in a sequence")]
    [DataRow(new Byte[] { 0x30, 0x02, 0x30, 0x00 }, DisplayName = "empty policy")]
    [DataRow(new Byte[] { 0x30, 0x04, 0x30, 0x02, 0x06, 0x00 }, DisplayName = "empty OID")]
    [DataRow(new Byte[] { 0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x2A }, DisplayName = "INTEGER instead of OID")]
    [DataRow(new Byte[] { 0x30, 0x07, 0x30, 0x05, 0x06, 0x01, 0x2A, 0x04, 0x00 }, DisplayName = "qualifiers not a sequence")]
    [DataRow(new Byte[] { 0x30, 0x09, 0x30, 0x07, 0x06, 0x01, 0x2A, 0x30, 0x00, 0x05, 0x00 }, DisplayName = "extra element after qualifiers")]
    public void DecodeRejectsInvalidStructure(Byte[] data) {
        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new X509ApplicationPoliciesExtension(data, false));
    }
    [TestMethod]
    public void ConvertExtensionKeepsCriticalFlag() {
        var source = new X509Extension(X509ExtensionOid.ApplicationPolicies, _both, false);

        X509Extension converted = source.ConvertExtension();

        Assert.IsInstanceOfType<X509ApplicationPoliciesExtension>(converted);
        Assert.IsFalse(converted.Critical);
    }
}
