using System;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.PKI.Cryptography.X509Certificates;

namespace SysadminsLV.PKI.Tests.Cryptography.X509Certificates;

[TestClass]
public class X509CertificatePolicyTests {
    // 2.5.29.32.0
    static readonly Byte[] _oidOnly = [0x30, 0x06, 0x06, 0x04, 0x55, 0x1D, 0x20, 0x00];
    // CPS "http://a"
    static readonly Byte[] _cps = [
        0x30, 0x14, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x01,
        0x16, 0x08, 0x68, 0x74, 0x74, 0x70, 0x3A, 0x2F, 0x2F, 0x61
    ];
    static readonly Byte[] _withCps = [0x30, 0x1E, 0x06, 0x04, 0x55, 0x1D, 0x20, 0x00, 0x30, 0x16, .. _cps];

    [TestMethod]
    public void EncodeOidOnly() {
        Assert.AreSequenceEqual(_oidOnly, new X509CertificatePolicy("2.5.29.32.0").Encode());
    }
    [TestMethod]
    public void EncodeWithQualifier() {
        var policy = new X509CertificatePolicy("2.5.29.32.0");
        policy.Add(new X509PolicyQualifier("http://a"));

        Assert.AreSequenceEqual(_withCps, policy.Encode());
    }
    [TestMethod]
    public void EncodeIsRepeatable() {
        var policy = new X509CertificatePolicy("2.5.29.32.0", [new X509PolicyQualifier("http://a")]);

        Byte[] first = policy.Encode();
        Byte[] second = policy.Encode();

        Assert.AreSequenceEqual(first, second);
        Assert.AreSequenceEqual(_withCps, second);
    }
    [TestMethod]
    public void EncodeReflectsAddAndRemove() {
        var policy = new X509CertificatePolicy("2.5.29.32.0");
        policy.Add(new X509PolicyQualifier("http://a"));
        Assert.IsTrue(policy.Remove(0));

        Assert.AreSequenceEqual(_oidOnly, policy.Encode());
    }
    [TestMethod]
    public void RemoveOutOfRangeReturnsFalse() {
        var policy = new X509CertificatePolicy("2.5.29.32.0");

        Assert.IsFalse(policy.Remove(0));
        Assert.IsFalse(policy.Remove(-1));
    }
    [TestMethod]
    public void QualifiersCtorCopiesCollection() {
        var qualifiers = new X509PolicyQualifierCollection([new X509PolicyQualifier("http://a")]);
        var policy = new X509CertificatePolicy("2.5.29.32.0", qualifiers);

        qualifiers.Clear();

        Assert.HasCount(1, policy.PolicyQualifiers);
    }
    [TestMethod]
    public void PolicyQualifiersReturnsCopy() {
        var policy = new X509CertificatePolicy("2.5.29.32.0", [new X509PolicyQualifier("http://a")]);

        policy.PolicyQualifiers.Clear();

        Assert.HasCount(1, policy.PolicyQualifiers);
        Assert.AreSequenceEqual(_withCps, policy.Encode());
    }
    [TestMethod]
    public void PolicyOidReturnsNewInstance() {
        var policy = new X509CertificatePolicy("2.5.29.32.0");

        Assert.AreEqual("2.5.29.32.0", policy.PolicyOid.Value);
        Assert.AreNotSame(policy.PolicyOid, policy.PolicyOid);
    }
    [TestMethod]
    public void CtorNullArguments() {
        Assert.ThrowsExactly<ArgumentNullException>(() => new X509CertificatePolicy((String)null!));
        Assert.ThrowsExactly<ArgumentNullException>(() => new X509CertificatePolicy("1.2.3", null!));
        Assert.ThrowsExactly<ArgumentNullException>(() => new X509CertificatePolicy("1.2.3").Add(null!));
    }
    [TestMethod]
    public void CtorRejectsNullQualifierElement() {
        var qualifiers = new X509PolicyQualifierCollection([null!]);

        Assert.ThrowsExactly<ArgumentException>(() => new X509CertificatePolicy("1.2.3", qualifiers));
    }
    [TestMethod]
    [DataRow("", DisplayName = "empty")]
    [DataRow(" ", DisplayName = "space")]
    [DataRow("1", DisplayName = "single arc")]
    [DataRow("1.", DisplayName = "trailing dot")]
    [DataRow(".1.2", DisplayName = "leading dot")]
    [DataRow("1..2", DisplayName = "empty arc")]
    [DataRow("1.a.2", DisplayName = "letter")]
    [DataRow("1.-2", DisplayName = "negative arc")]
    [DataRow("3.1", DisplayName = "first arc 3")]
    [DataRow("1.40", DisplayName = "second arc 40 under 1")]
    [DataRow("0.99", DisplayName = "second arc 99 under 0")]
    [DataRow("1.02", DisplayName = "leading zero")]
    [DataRow("1.2.03", DisplayName = "leading zero in later arc")]
    [DataRow("1.2.", DisplayName = "trailing dot after arcs")]
    public void CtorRejectsInvalidOid(String oid) {
        Assert.ThrowsExactly<ArgumentException>(() => new X509CertificatePolicy(oid));
    }
    [TestMethod]
    [DataRow("2.5.29.32.0")]
    [DataRow("2.999")]
    [DataRow("1.3.6.1.4.1.311.21.8.1.2")]
    [DataRow("0.39")]
    [DataRow("2.25.329800735698586629295641978511506172918")]
    [DataRow("1.2.99999999999999999999999999999999999999")]
    public void CtorAcceptsValidOid(String oid) {
        Assert.AreEqual(oid, new X509CertificatePolicy(oid).PolicyOid.Value);
    }

    [TestMethod]
    public void EncodesArcsWiderThan64Bits() {
        // 2.25.<UUID as decimal>: the OID that needs a 128-bit arc
        const String oid = "2.25.329800735698586629295641978511506172918";

        var decoded = new X509CertificatePolicy(new X509CertificatePolicy(oid).Encode());

        Assert.AreEqual(oid, decoded.PolicyOid.Value);
    }

    [TestMethod]
    public void DecodeOidOnly() {
        var policy = new X509CertificatePolicy(_oidOnly);

        Assert.AreEqual("2.5.29.32.0", policy.PolicyOid.Value);
        Assert.HasCount(0, policy.PolicyQualifiers);
    }
    [TestMethod]
    public void DecodeWithQualifier() {
        var policy = new X509CertificatePolicy(_withCps);

        Assert.AreEqual("2.5.29.32.0", policy.PolicyOid.Value);
        Assert.HasCount(1, policy.PolicyQualifiers);
        Assert.AreEqual("http://a", policy.PolicyQualifiers[0].PolicyUrlString);
        Assert.AreSequenceEqual(_withCps, policy.Encode());
    }
    [TestMethod]
    public void DecodeKeepsUnknownQualifier() {
        // policy 1.2 with one qualifier: SEQUENCE { OID 1.2.3, NULL }
        Byte[] data = [0x30, 0x0D, 0x06, 0x01, 0x2A, 0x30, 0x08, 0x30, 0x06, 0x06, 0x02, 0x2A, 0x03, 0x05, 0x00];

        var policy = new X509CertificatePolicy(data);

        Assert.AreEqual(X509PolicyQualifierType.Unknown, policy.PolicyQualifiers[0].Type);
        Assert.AreSequenceEqual(data, policy.Encode());
    }
    [TestMethod]
    public void DecodeIsIndependentOfInputBuffer() {
        Byte[] data = [.. _withCps];
        var policy = new X509CertificatePolicy(data);

        Array.Clear(data, 0, data.Length);

        Assert.AreSequenceEqual(_withCps, policy.Encode());
    }
    [TestMethod]
    public void DecodeDoesNotValidateOidValue() {
        // 2.999.3: second arc above 39 is fine under arc 2
        Byte[] data = [0x30, 0x05, 0x06, 0x03, 0x88, 0x37, 0x03];

        Assert.AreEqual("2.999.3", new X509CertificatePolicy(data).PolicyOid.Value);
    }
    [TestMethod]
    public void DecodeEmptyThrowsArgumentException() {
        Assert.ThrowsExactly<ArgumentException>(() => new X509CertificatePolicy(ReadOnlyMemory<Byte>.Empty));
        Assert.ThrowsExactly<ArgumentException>(() => new X509CertificatePolicy((Byte[])null!));
    }
    [TestMethod]
    [DataRow(new Byte[] { 0x31, 0x06, 0x06, 0x04, 0x55, 0x1D, 0x20, 0x00 }, DisplayName = "wrong outer tag")]
    [DataRow(new Byte[] { 0x30, 0x00 }, DisplayName = "empty sequence")]
    [DataRow(new Byte[] { 0x30, 0x06, 0x06, 0x04, 0x55, 0x1D, 0x20, 0x00, 0x00 }, DisplayName = "trailing byte")]
    [DataRow(new Byte[] { 0x30, 0x06, 0x02, 0x04, 0x55, 0x1D, 0x20, 0x00 }, DisplayName = "INTEGER instead of OID")]
    [DataRow(new Byte[] { 0x30, 0x02, 0x06, 0x00 }, DisplayName = "empty OID")]
    [DataRow(new Byte[] { 0x30, 0x06, 0x06, 0x09, 0x55, 0x1D, 0x20, 0x00 }, DisplayName = "OID overruns")]
    [DataRow(new Byte[] { 0x30, 0x20, 0x06, 0x04, 0x55, 0x1D, 0x20, 0x00 }, DisplayName = "outer length overruns")]
    [DataRow(new Byte[] { 0x30, 0x08, 0x06, 0x04, 0x55, 0x1D, 0x20, 0x00, 0x30, 0x00 }, DisplayName = "empty qualifier sequence")]
    [DataRow(new Byte[] { 0x30, 0x08, 0x06, 0x04, 0x55, 0x1D, 0x20, 0x00, 0x04, 0x00 }, DisplayName = "qualifiers not a sequence")]
    [DataRow(new Byte[] { 0x30, 0x0A, 0x06, 0x04, 0x55, 0x1D, 0x20, 0x00, 0x30, 0x02, 0x05, 0x00 }, DisplayName = "qualifier not a sequence")]
    public void DecodeRejectsInvalidStructure(Byte[] data) {
        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new X509CertificatePolicy(data));
    }
    [TestMethod]
    public void DecodeRejectsSiblingAfterQualifiers() {
        Byte[] data = [0x30, 0x20, 0x06, 0x04, 0x55, 0x1D, 0x20, 0x00, 0x30, 0x16, .. _cps, 0x05, 0x00];

        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new X509CertificatePolicy(data));
    }
}
