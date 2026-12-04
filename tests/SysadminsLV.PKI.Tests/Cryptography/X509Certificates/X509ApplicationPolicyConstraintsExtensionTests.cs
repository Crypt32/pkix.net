using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.PKI.Cryptography.X509Certificates;

namespace SysadminsLV.PKI.Tests.Cryptography.X509Certificates;

[TestClass]
public class X509ApplicationPolicyConstraintsExtensionTests {
    static AsnEncodedData asnData(params Byte[] rawData) {
        return new AsnEncodedData(new Oid(X509ExtensionOid.ApplicationPolicyConstraints), rawData);
    }

    [TestMethod]
    [DataRow(new Byte[] { 0x30, 0x03, 0x80, 0x01, 0x06 }, 6, null)]
    [DataRow(new Byte[] { 0x30, 0x03, 0x81, 0x01, 0x0A }, null, 10)]
    [DataRow(new Byte[] { 0x30, 0x06, 0x80, 0x01, 0x06, 0x81, 0x01, 0x0A }, 6, 10)]
    [DataRow(new Byte[] { 0x30, 0x03, 0x80, 0x01, 0x00 }, 0, null)]
    [DataRow(new Byte[] { 0x30, 0x04, 0x80, 0x02, 0x00, 0x80 }, 128, null)]
    [DataRow(new Byte[] { 0x30, 0x06, 0x80, 0x04, 0x7F, 0xFF, 0xFF, 0xFF }, Int32.MaxValue, null)]
    // the extension does not insist on minimal INTEGER encoding
    [DataRow(new Byte[] { 0x30, 0x07, 0x80, 0x05, 0x00, 0x00, 0x00, 0x00, 0x06 }, 6, null)]
    // empty sequence is forbidden to issue (RFC 5280), but it is valid ASN.1 and decoding does not enforce it
    [DataRow(new Byte[] { 0x30, 0x00 }, null, null)]
    // negative values are decoded as is
    [DataRow(new Byte[] { 0x30, 0x03, 0x80, 0x01, 0xFF }, -1, null)]
    public void DecodeValidValues(Byte[] rawData, Int32? expectedRequire, Int32? expectedInhibit) {
        var ext = new X509ApplicationPolicyConstraintsExtension(asnData(rawData), true);

        Assert.AreEqual(X509ExtensionOid.ApplicationPolicyConstraints, ext.Oid!.Value);
        Assert.AreEqual(expectedRequire, ext.RequireExplicitPolicy);
        Assert.AreEqual(expectedInhibit, ext.InhibitPolicyMapping);
        Assert.AreSequenceEqual(rawData, ext.RawData);
    }
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void DecodeUsesCriticalFlagFromCaller(Boolean critical) {
        var ext = new X509ApplicationPolicyConstraintsExtension(asnData(0x30, 0x03, 0x80, 0x01, 0x06), critical);

        Assert.AreEqual(critical, ext.Critical);
    }
    [TestMethod]
    public void ObsoleteCtorIsAlwaysCritical() {
#pragma warning disable CS0618
        var ext = new X509ApplicationPolicyConstraintsExtension(asnData(0x30, 0x03, 0x80, 0x01, 0x06));
#pragma warning restore CS0618

        Assert.IsTrue(ext.Critical);
        Assert.AreEqual(6, ext.RequireExplicitPolicy);
    }
    [TestMethod]
    [DataRow(new Byte[] { 0x31, 0x03, 0x80, 0x01, 0x06 }, DisplayName = "wrong outer tag")]
    [DataRow(new Byte[] { 0x30, 0x03, 0x80, 0x01, 0x06, 0x00 }, DisplayName = "trailing bytes after sequence")]
    [DataRow(new Byte[] { 0x30, 0x06, 0x80, 0x01, 0x06, 0x80, 0x01, 0x07 }, DisplayName = "duplicate requireExplicitPolicy")]
    [DataRow(new Byte[] { 0x30, 0x06, 0x81, 0x01, 0x06, 0x81, 0x01, 0x07 }, DisplayName = "duplicate inhibitPolicyMapping")]
    [DataRow(new Byte[] { 0x30, 0x06, 0x81, 0x01, 0x0A, 0x80, 0x01, 0x06 }, DisplayName = "out of order")]
    [DataRow(new Byte[] { 0x30, 0x03, 0x82, 0x01, 0x06 }, DisplayName = "unknown context tag")]
    [DataRow(new Byte[] { 0x30, 0x03, 0x02, 0x01, 0x06 }, DisplayName = "universal INTEGER instead of implicit tag")]
    [DataRow(new Byte[] { 0x30, 0x09, 0x80, 0x01, 0x06, 0x81, 0x01, 0x0A, 0x82, 0x01, 0x01 }, DisplayName = "unexpected third element")]
    [DataRow(new Byte[] { 0x30, 0x02, 0x80, 0x00 }, DisplayName = "empty INTEGER content")]
    [DataRow(new Byte[] { 0x30, 0x07, 0x80, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00 }, DisplayName = "value does not fit Int32")]
    [DataRow(new Byte[] { 0x30, 0x07, 0x80, 0x05, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF }, DisplayName = "negative value does not fit Int32")]
    public void DecodeInvalidStructureThrows(Byte[] rawData) {
        Assert.ThrowsExactly<Asn1InvalidTagException>(
            () => new X509ApplicationPolicyConstraintsExtension(asnData(rawData), true));
    }
    [TestMethod]
    public void DecodeNullThrows() {
        Assert.ThrowsExactly<ArgumentNullException>(
            () => new X509ApplicationPolicyConstraintsExtension((AsnEncodedData)null!, true));
#pragma warning disable CS0618
        Assert.ThrowsExactly<ArgumentNullException>(
            () => new X509ApplicationPolicyConstraintsExtension(null!));
#pragma warning restore CS0618
    }
    [TestMethod]
    public void MemoryCtorDecodesAndCopiesInput() {
        Byte[] source = [0x30, 0x06, 0x80, 0x01, 0x06, 0x81, 0x01, 0x0A];
        var ext = new X509ApplicationPolicyConstraintsExtension(source.AsMemory(), false);

        source[4] = 0x07;

        Assert.IsFalse(ext.Critical);
        Assert.AreEqual(6, ext.RequireExplicitPolicy);
        Assert.AreEqual(10, ext.InhibitPolicyMapping);
        Assert.AreEqual(0x06, ext.RawData[4]);
    }
    [TestMethod]
    public void MemoryCtorRejectsEmptyAndInvalid() {
        Assert.ThrowsExactly<ArgumentException>(
            () => new X509ApplicationPolicyConstraintsExtension(ReadOnlyMemory<Byte>.Empty, true));
        Assert.ThrowsExactly<ArgumentException>(
            () => new X509ApplicationPolicyConstraintsExtension((Byte[])null!, true));
        Assert.ThrowsExactly<ArgumentException>(
            () => new X509ApplicationPolicyConstraintsExtension(asnData(), true));
        Assert.ThrowsExactly<Asn1InvalidTagException>(
            () => new X509ApplicationPolicyConstraintsExtension(new Byte[] { 0x31, 0x00 }, true));
    }
    [TestMethod]
    public void DecodeIsNotAffectedByLaterSourceMutation() {
        Byte[] source = [0x30, 0x03, 0x80, 0x01, 0x06];
        var ext = new X509ApplicationPolicyConstraintsExtension(asnData(source), true);

        source[4] = 0x07;

        Assert.AreEqual(6, ext.RequireExplicitPolicy);
        Assert.AreSequenceEqual(new Byte[] { 0x30, 0x03, 0x80, 0x01, 0x06 }, ext.RawData);
    }

    [TestMethod]
    [DataRow(6, 10, new Byte[] { 0x30, 0x06, 0x80, 0x01, 0x06, 0x81, 0x01, 0x0A })]
    [DataRow(6, null, new Byte[] { 0x30, 0x03, 0x80, 0x01, 0x06 })]
    [DataRow(null, 10, new Byte[] { 0x30, 0x03, 0x81, 0x01, 0x0A })]
    [DataRow(0, 0, new Byte[] { 0x30, 0x06, 0x80, 0x01, 0x00, 0x81, 0x01, 0x00 })]
    [DataRow(127, null, new Byte[] { 0x30, 0x03, 0x80, 0x01, 0x7F })]
    // 128 needs a leading zero octet, otherwise it would be a negative INTEGER
    [DataRow(128, null, new Byte[] { 0x30, 0x04, 0x80, 0x02, 0x00, 0x80 })]
    [DataRow(256, 65536, new Byte[] { 0x30, 0x09, 0x80, 0x02, 0x01, 0x00, 0x81, 0x03, 0x01, 0x00, 0x00 })]
    [DataRow(Int32.MaxValue, Int32.MaxValue, new Byte[] { 0x30, 0x0C, 0x80, 0x04, 0x7F, 0xFF, 0xFF, 0xFF, 0x81, 0x04, 0x7F, 0xFF, 0xFF, 0xFF })]
    public void EncodeProducesExactBytesAndRoundTrips(Int32? require, Int32? inhibit, Byte[] expected) {
        var ext = new X509ApplicationPolicyConstraintsExtension(require, inhibit);

        Assert.IsTrue(ext.Critical);
        Assert.AreEqual(X509ExtensionOid.ApplicationPolicyConstraints, ext.Oid!.Value);
        Assert.AreEqual(require, ext.RequireExplicitPolicy);
        Assert.AreEqual(inhibit, ext.InhibitPolicyMapping);
        Assert.AreSequenceEqual(expected, ext.RawData);

        var decoded = new X509ApplicationPolicyConstraintsExtension(asnData(ext.RawData), true);
        Assert.AreEqual(require, decoded.RequireExplicitPolicy);
        Assert.AreEqual(inhibit, decoded.InhibitPolicyMapping);
    }
    [TestMethod]
    public void EncodeBothNullThrows() {
        Assert.ThrowsExactly<ArgumentException>(() => new X509ApplicationPolicyConstraintsExtension(null, null));
    }
    [TestMethod]
    [DataRow(-1, null, "explicitPolicy")]
    [DataRow(null, -1, "inhibitPolicy")]
    [DataRow(6, Int32.MinValue, "inhibitPolicy")]
    public void EncodeNegativeThrows(Int32? require, Int32? inhibit, String paramName) {
        var ex = Assert.ThrowsExactly<ArgumentOutOfRangeException>(
            () => new X509ApplicationPolicyConstraintsExtension(require, inhibit));

        Assert.AreEqual(paramName, ex.ParamName);
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void ConvertExtensionKeepsCriticalFlag(Boolean critical) {
        var source = new X509Extension(
            new Oid(X509ExtensionOid.ApplicationPolicyConstraints),
            [0x30, 0x06, 0x80, 0x01, 0x06, 0x81, 0x01, 0x0A],
            critical);

        X509Extension converted = source.ConvertExtension();

        var ext = Assert.IsInstanceOfType<X509ApplicationPolicyConstraintsExtension>(converted);
        Assert.AreEqual(critical, ext.Critical);
        Assert.AreEqual(6, ext.RequireExplicitPolicy);
        Assert.AreEqual(10, ext.InhibitPolicyMapping);
    }
}