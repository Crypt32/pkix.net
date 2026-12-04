using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.PKI.Cryptography.X509Certificates;

namespace SysadminsLV.PKI.Tests.Cryptography.X509Certificates;

[TestClass]
public class X509CertificatePoliciesExtensionTests {
    // 2.5.29.32.0 and 1.2.3.4 with CPS qualifier "http://a"
    static readonly Byte[] _anyPolicy = [0x30, 0x06, 0x06, 0x04, 0x55, 0x1D, 0x20, 0x00];
    static readonly Byte[] _cps = [
        0x30, 0x14, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x01,
        0x16, 0x08, 0x68, 0x74, 0x74, 0x70, 0x3A, 0x2F, 0x2F, 0x61
    ];
    static readonly Byte[] _second = [0x30, 0x1D, 0x06, 0x03, 0x2A, 0x03, 0x04, 0x30, 0x16, .. _cps];
    static readonly Byte[] _both = [0x30, (Byte)(_anyPolicy.Length + _second.Length), .. _anyPolicy, .. _second];

    static X509CertificatePolicyCollection createPolicies() {
        var second = new X509CertificatePolicy("1.2.3.4");
        second.Add(new X509PolicyQualifier("http://a"));

        return new X509CertificatePolicyCollection([new X509CertificatePolicy("2.5.29.32.0"), second]);
    }

    [TestMethod]
    public void CreateProducesExactBytes() {
        var ext = new X509CertificatePoliciesExtension(createPolicies(), false);

        Assert.AreSequenceEqual(_both, ext.RawData);
        Assert.AreEqual(X509ExtensionOid.CertificatePolicies, ext.Oid!.Value);
    }
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void CreateKeepsCriticalFlag(Boolean critical) {
        Assert.AreEqual(critical, new X509CertificatePoliciesExtension(createPolicies(), critical).Critical);
    }
    [TestMethod]
    public void CreateCopiesCollection() {
        X509CertificatePolicyCollection policies = createPolicies();
        var ext = new X509CertificatePoliciesExtension(policies, false);

        policies.Clear();

        Assert.HasCount(2, ext.Policies);
        Assert.AreSequenceEqual(_both, ext.RawData);
    }
    [TestMethod]
    public void PoliciesReturnsCopy() {
        var ext = new X509CertificatePoliciesExtension(createPolicies(), false);

        ext.Policies.Clear();

        Assert.HasCount(2, ext.Policies);
    }
    [TestMethod]
    public void CreateRejectsNull() {
        Assert.ThrowsExactly<ArgumentNullException>(() => new X509CertificatePoliciesExtension((X509CertificatePolicyCollection)null!, false));
    }
    [TestMethod]
    public void CreateRejectsEmpty() {
        Assert.ThrowsExactly<ArgumentException>(() => new X509CertificatePoliciesExtension(new X509CertificatePolicyCollection(), false));
    }
    [TestMethod]
    public void CreateRejectsNullElement() {
        var policies = new X509CertificatePolicyCollection([new X509CertificatePolicy("1.2.3"), null!]);

        Assert.ThrowsExactly<ArgumentException>(() => new X509CertificatePoliciesExtension(policies, false));
    }
    [TestMethod]
    public void CreateRejectsDuplicatedOid() {
        // the collection constructor does not remove duplicates, only Add does
        var policies = new X509CertificatePolicyCollection([new X509CertificatePolicy("1.2.3"), new X509CertificatePolicy("1.2.3")]);

        Assert.ThrowsExactly<ArgumentException>(() => new X509CertificatePoliciesExtension(policies, false));
    }

    [TestMethod]
    public void DecodeFromBytes() {
        var ext = new X509CertificatePoliciesExtension(_both, true);

        Assert.IsTrue(ext.Critical);
        Assert.HasCount(2, ext.Policies);
        Assert.AreEqual("2.5.29.32.0", ext.Policies[0].PolicyOid.Value);
        Assert.AreEqual("http://a", ext.Policies[1].PolicyQualifiers[0].PolicyUrlString);
        Assert.AreSequenceEqual(_both, ext.RawData);
    }
    [TestMethod]
    public void DecodeFromAsnEncodedData() {
        var ext = new X509CertificatePoliciesExtension(new AsnEncodedData(_both), false);

        Assert.IsFalse(ext.Critical);
        Assert.HasCount(2, ext.Policies);
    }
    [TestMethod]
    public void DecodeCopiesInput() {
        Byte[] data = [.. _both];
        var ext = new X509CertificatePoliciesExtension(data, false);

        Array.Clear(data, 0, data.Length);

        Assert.AreSequenceEqual(_both, ext.RawData);
    }
    [TestMethod]
    public void DecodeKeepsDuplicatesLeniently() {
        Byte[] data = [0x30, 0x10, .. _anyPolicy, .. _anyPolicy];

        Assert.HasCount(2, new X509CertificatePoliciesExtension(data, false).Policies);
    }
    [TestMethod]
    public void DecodeNullAsnEncodedDataThrows() {
        Assert.ThrowsExactly<ArgumentNullException>(() => new X509CertificatePoliciesExtension((AsnEncodedData)null!, false));
    }
    [TestMethod]
    public void DecodeEmptyThrowsArgumentException() {
        Assert.ThrowsExactly<ArgumentException>(() => new X509CertificatePoliciesExtension(ReadOnlyMemory<Byte>.Empty, false));
        Assert.ThrowsExactly<ArgumentException>(() => new X509CertificatePoliciesExtension((Byte[])null!, false));
    }
    [TestMethod]
    [DataRow(new Byte[] { 0x30, 0x00 }, DisplayName = "empty sequence")]
    [DataRow(new Byte[] { 0x31, 0x08, 0x30, 0x06, 0x06, 0x04, 0x55, 0x1D, 0x20, 0x00 }, DisplayName = "wrong outer tag")]
    [DataRow(new Byte[] { 0x30, 0x08, 0x30, 0x06, 0x06, 0x04, 0x55, 0x1D, 0x20, 0x00, 0x00 }, DisplayName = "trailing byte")]
    [DataRow(new Byte[] { 0x30, 0x04, 0x30, 0x02, 0x05, 0x00 }, DisplayName = "policy without OID")]
    [DataRow(new Byte[] { 0x04, 0x00 }, DisplayName = "not a sequence")]
    public void DecodeRejectsInvalidStructure(Byte[] data) {
        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new X509CertificatePoliciesExtension(data, false));
    }
    [TestMethod]
    public void ConvertExtensionKeepsCriticalFlag() {
        var source = new X509Extension(X509ExtensionOid.CertificatePolicies, _both, false);

        X509Extension converted = source.ConvertExtension();

        Assert.IsInstanceOfType<X509CertificatePoliciesExtension>(converted);
        Assert.IsFalse(converted.Critical);
    }
}
