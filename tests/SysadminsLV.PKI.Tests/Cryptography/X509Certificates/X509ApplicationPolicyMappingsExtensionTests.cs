using System;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.PKI.Cryptography.X509Certificates;

namespace SysadminsLV.PKI.Tests.Cryptography.X509Certificates;

[TestClass]
public class X509ApplicationPolicyMappingsExtensionTests {
    const String AnyPolicy = "1.3.6.1.4.1.311.10.12.1";

    static AsnEncodedData asnData(params Byte[] rawData) {
        return new AsnEncodedData(new Oid(X509ExtensionOid.ApplicationPolicyMappings), rawData);
    }
    static OidMapping map(String issuer, String subject) {
        return new OidMapping(new Oid(issuer), new Oid(subject));
    }
    static Byte[] encoded(params OidMapping[] mappings) {
        return new OidMappingCollection(mappings).Encode();
    }
    // 1.2.3 -> 1.2.4, 1.2.5 -> 1.2.6
    static readonly Byte[] _twoMappings = [
        0x30, 0x14,
        0x30, 0x08, 0x06, 0x02, 0x2A, 0x03, 0x06, 0x02, 0x2A, 0x04,
        0x30, 0x08, 0x06, 0x02, 0x2A, 0x05, 0x06, 0x02, 0x2A, 0x06
    ];

    [TestMethod]
    public void DecodeKnownExtensionValue() {
        var asn = new AsnEncodedData(Convert.FromBase64String(Extensions.AppPolicyMappings));
        var ext = new X509ApplicationPolicyMappingsExtension(asn, true);

        Assert.IsTrue(ext.Critical);
        Assert.AreEqual(X509ExtensionOid.ApplicationPolicyMappings, ext.Oid!.Value);
        Assert.HasCount(2, ext.OidMappings);
        Assert.AreEqual("1.3.6.1.4.1.311.21.64", ext.OidMappings[0].IssuerDomainOid.Value);
        Assert.AreEqual("1.2.3.4.98", ext.OidMappings[0].SubjectDomainOid.Value);
        Assert.AreEqual("1.3.6.1.4.1.311.21.65", ext.OidMappings[1].IssuerDomainOid.Value);
        Assert.AreEqual("1.2.3.4.100", ext.OidMappings[1].SubjectDomainOid.Value);
        Assert.AreEqual(Extensions.AppPolicyMappings, Convert.ToBase64String(ext.RawData));
    }
    [TestMethod]
    public void EncodeKnownExtensionValue() {
        var ext = new X509ApplicationPolicyMappingsExtension(new OidMappingCollection([map("1.3.6.1.4.1.311.21.64", "1.2.3.4.98"), map("1.3.6.1.4.1.311.21.65", "1.2.3.4.100")]));

        Assert.IsTrue(ext.Critical);
        Assert.AreEqual(X509ExtensionOid.ApplicationPolicyMappings, ext.Oid!.Value);
        Assert.AreEqual(Extensions.AppPolicyMappings, Convert.ToBase64String(ext.RawData));
    }
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void DecodeUsesCriticalFlagFromCaller(Boolean critical) {
        var ext = new X509ApplicationPolicyMappingsExtension(asnData(_twoMappings), critical);

        Assert.AreEqual(critical, ext.Critical);
        Assert.HasCount(2, ext.OidMappings);
    }
    [TestMethod]
    public void ObsoleteCtorIsAlwaysCritical() {
#pragma warning disable CS0618
        var ext = new X509ApplicationPolicyMappingsExtension(asnData(_twoMappings));
#pragma warning restore CS0618

        Assert.IsTrue(ext.Critical);
        Assert.HasCount(2, ext.OidMappings);
    }
    [TestMethod]
    [DataRow(new Byte[] { 0x30, 0x00 }, DisplayName = "empty sequence (SIZE 1..MAX)")]
    [DataRow(new Byte[] { 0x31, 0x08, 0x30, 0x06, 0x06, 0x01, 0x2A, 0x06, 0x01, 0x2A }, DisplayName = "wrong outer tag")]
    [DataRow(new Byte[] { 0x30, 0x08, 0x30, 0x06, 0x06, 0x01, 0x2A, 0x06, 0x01, 0x2A, 0x00 }, DisplayName = "trailing bytes after sequence")]
    [DataRow(new Byte[] { 0x30, 0x05, 0x30, 0x03, 0x06, 0x01, 0x2A }, DisplayName = "mapping with one OID")]
    [DataRow(new Byte[] { 0x30, 0x08, 0x02, 0x01, 0x01, 0x30, 0x03, 0x06, 0x01, 0x2A }, DisplayName = "element is not a mapping")]
    [DataRow(new Byte[] { 0x30, 0x0A, 0x30, 0x08, 0x06, 0x02, 0x2A, 0x03, 0x06, 0x02, 0x2A }, DisplayName = "truncated")]
    [DataRow(new Byte[] { 0x02, 0x01, 0x01 }, DisplayName = "not a sequence")]
    public void DecodeInvalidStructureThrows(Byte[] rawData) {
        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new X509ApplicationPolicyMappingsExtension(asnData(rawData), true));
    }
    [TestMethod]
    public void DecodeNullThrows() {
        Assert.ThrowsExactly<ArgumentNullException>(() => new X509ApplicationPolicyMappingsExtension((AsnEncodedData)null!, true));
#pragma warning disable CS0618
        Assert.ThrowsExactly<ArgumentNullException>(() => new X509ApplicationPolicyMappingsExtension((AsnEncodedData)null!));
#pragma warning restore CS0618
    }
    [TestMethod]
    public void MemoryCtorDecodesAndCopiesInput() {
        Byte[] source = _twoMappings.ToArray();
        var ext = new X509ApplicationPolicyMappingsExtension(source.AsMemory(), false);

        source[7] = 0x09;

        Assert.IsFalse(ext.Critical);
        Assert.AreEqual("1.2.3", ext.OidMappings[0].IssuerDomainOid.Value);
        Assert.AreSequenceEqual(_twoMappings, ext.RawData);
    }
    [TestMethod]
    public void MemoryCtorRejectsEmpty() {
        Assert.ThrowsExactly<ArgumentException>(() => new X509ApplicationPolicyMappingsExtension(ReadOnlyMemory<Byte>.Empty, true));
        Assert.ThrowsExactly<ArgumentException>(() => new X509ApplicationPolicyMappingsExtension((Byte[])null!, true));
        Assert.ThrowsExactly<ArgumentException>(() => new X509ApplicationPolicyMappingsExtension(asnData(), true));
    }
    [TestMethod]
    public void DecodeIsNotAffectedByLaterSourceMutation() {
        Byte[] source = _twoMappings.ToArray();
        var ext = new X509ApplicationPolicyMappingsExtension(asnData(source), true);

        source[7] = 0x09;

        Assert.AreEqual("1.2.3", ext.OidMappings[0].IssuerDomainOid.Value);
        Assert.AreSequenceEqual(_twoMappings, ext.RawData);
    }
    [TestMethod]
    public void DecodeIsLenientAboutAnyPolicy() {
        // decoding does not validate what is mapped: the extension may come from a third party and may be non-critical
        var issuerSide = new X509ApplicationPolicyMappingsExtension(asnData(encoded(map(AnyPolicy, "1.2.3"))), false);
        var subjectSide = new X509ApplicationPolicyMappingsExtension(asnData(encoded(map("1.2.3", AnyPolicy))), true);
        var second = new X509ApplicationPolicyMappingsExtension(asnData(encoded(map("1.2.3", "1.2.4"), map("1.2.5", AnyPolicy))), false);

        Assert.AreEqual(AnyPolicy, issuerSide.OidMappings[0].IssuerDomainOid.Value);
        Assert.AreEqual(AnyPolicy, subjectSide.OidMappings[0].SubjectDomainOid.Value);
        Assert.HasCount(2, second.OidMappings);
    }
    [TestMethod]
    public void OneToManyAndDuplicateMappingsAreAccepted() {
        Byte[] oneToMany = encoded(map("1.2.3", "1.2.4"), map("1.2.3", "1.2.5"));
        Byte[] duplicate = encoded(map("1.2.3", "1.2.4"), map("1.2.3", "1.2.4"));

        Assert.HasCount(2, new X509ApplicationPolicyMappingsExtension(asnData(oneToMany), true).OidMappings);
        Assert.HasCount(2, new X509ApplicationPolicyMappingsExtension(asnData(duplicate), true).OidMappings);
    }

    [TestMethod]
    public void EncodeProducesExactBytesAndRoundTrips() {
        var ext = new X509ApplicationPolicyMappingsExtension(new OidMappingCollection([map("1.2.3", "1.2.4"), map("1.2.5", "1.2.6")]));

        Assert.IsTrue(ext.Critical);
        Assert.AreEqual(X509ExtensionOid.ApplicationPolicyMappings, ext.Oid!.Value);
        Assert.HasCount(2, ext.OidMappings);
        Assert.AreSequenceEqual(_twoMappings, ext.RawData);

        var decoded = new X509ApplicationPolicyMappingsExtension(asnData(ext.RawData), true);
        Assert.HasCount(2, decoded.OidMappings);
        Assert.AreEqual("1.2.5", decoded.OidMappings[1].IssuerDomainOid.Value);
        Assert.AreEqual("1.2.6", decoded.OidMappings[1].SubjectDomainOid.Value);
    }
    [TestMethod]
    public void EncodeNullCollectionThrows() {
        var ex = Assert.ThrowsExactly<ArgumentNullException>(() => new X509ApplicationPolicyMappingsExtension((OidMappingCollection)null!));

        Assert.AreEqual("mappings", ex.ParamName);
    }
    [TestMethod]
    public void EncodeEmptyCollectionThrows() {
        var ex = Assert.ThrowsExactly<ArgumentException>(() => new X509ApplicationPolicyMappingsExtension(new OidMappingCollection()));

        Assert.AreEqual("mappings", ex.ParamName);
    }
    [TestMethod]
    public void EncodeNullElementThrows() {
        var ex = Assert.ThrowsExactly<ArgumentException>(
            () => new X509ApplicationPolicyMappingsExtension(new OidMappingCollection([map("1.2.3", "1.2.4"), null!])));

        Assert.AreEqual("mappings", ex.ParamName);
    }
    [TestMethod]
    public void EncodeRejectsAnyPolicyOnEitherSide() {
        Assert.ThrowsExactly<ArgumentException>(() => new X509ApplicationPolicyMappingsExtension(new OidMappingCollection([map(AnyPolicy, "1.2.3")])));
        Assert.ThrowsExactly<ArgumentException>(() => new X509ApplicationPolicyMappingsExtension(new OidMappingCollection([map("1.2.3", AnyPolicy)])));
        Assert.ThrowsExactly<ArgumentException>(() => new X509ApplicationPolicyMappingsExtension(new OidMappingCollection([map("1.2.3", "1.2.4"), map("1.2.5", AnyPolicy)])));
    }
    [TestMethod]
    public void EncodeIsNotAffectedByLaterCollectionMutation() {
        var source = new OidMappingCollection([map("1.2.3", "1.2.4"), map("1.2.5", "1.2.6")]);
        var ext = new X509ApplicationPolicyMappingsExtension(source);

        source[0] = map(AnyPolicy, "1.2.9");

        Assert.AreEqual("1.2.3", ext.OidMappings[0].IssuerDomainOid.Value);
        Assert.AreSequenceEqual(_twoMappings, ext.RawData);
    }
    [TestMethod]
    public void ObsoleteArrayCtorBehavesLikeCollectionCtor() {
#pragma warning disable CS0618
        var ext = new X509ApplicationPolicyMappingsExtension(new OidMapping[] { map("1.2.3", "1.2.4"), map("1.2.5", "1.2.6") });
        var nullEx = Assert.ThrowsExactly<ArgumentNullException>(() => new X509ApplicationPolicyMappingsExtension((OidMapping[])null!));
        Assert.ThrowsExactly<ArgumentException>(() => new X509ApplicationPolicyMappingsExtension(Array.Empty<OidMapping>()));
        Assert.ThrowsExactly<ArgumentException>(() => new X509ApplicationPolicyMappingsExtension(new OidMapping[] { map("1.2.3", "1.2.4"), null! }));
        Assert.ThrowsExactly<ArgumentException>(() => new X509ApplicationPolicyMappingsExtension(new OidMapping[] { map("1.2.3", AnyPolicy) }));
#pragma warning restore CS0618

        Assert.IsTrue(ext.Critical);
        Assert.AreSequenceEqual(_twoMappings, ext.RawData);
        Assert.AreEqual("mappings", nullEx.ParamName);
    }
    [TestMethod]
    public void OidMappingsGetterReturnsCopy() {
        var ext = new X509ApplicationPolicyMappingsExtension(asnData(_twoMappings), true);

        ext.OidMappings.Clear();

        Assert.HasCount(2, ext.OidMappings);
        Assert.AreSequenceEqual(_twoMappings, ext.RawData);
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void ConvertExtensionKeepsCriticalFlag(Boolean critical) {
        var source = new X509Extension(new Oid(X509ExtensionOid.ApplicationPolicyMappings), _twoMappings, critical);

        X509Extension converted = source.ConvertExtension();

        var ext = Assert.IsInstanceOfType<X509ApplicationPolicyMappingsExtension>(converted);
        Assert.AreEqual(critical, ext.Critical);
        Assert.HasCount(2, ext.OidMappings);
    }
}