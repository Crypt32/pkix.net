using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.PKI.Cryptography.X509Certificates;

namespace SysadminsLV.PKI.Tests.Cryptography.X509Certificates;

[TestClass]
public class X509PolicyQualifierTests {
    // 1.3.6.1.5.5.7.2.1 and 1.3.6.1.5.5.7.2.2
    static readonly Byte[] _cpsOid = [0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x01];
    static readonly Byte[] _noticeOid = [0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x02];

    static Byte[] seq(params Byte[][] parts) {
        Byte[] content = parts.SelectMany(x => x).ToArray();
        // lengths in tests are below 128 unless noted
        return new Byte[] { 0x30, (Byte)content.Length }.Concat(content).ToArray();
    }
    static Byte[] cps(Byte[] ia5String) => seq(_cpsOid, ia5String);
    static Byte[] notice(params Byte[][] userNoticeContent) => seq(_noticeOid, seq(userNoticeContent));
    static readonly Byte[] _urlA = [0x16, 0x08, 0x68, 0x74, 0x74, 0x70, 0x3A, 0x2F, 0x2F, 0x61];   // "http://a"
    static readonly Byte[] _textHi = [0x0C, 0x02, 0x48, 0x69];                                    // UTF8String "Hi"
    static readonly Byte[] _orgRef = [0x30, 0x0A, 0x0C, 0x03, 0x4F, 0x72, 0x67, 0x30, 0x03, 0x02, 0x01, 0x01]; // { "Org", { 1 } }

    [TestMethod]
    public void OidsAreDefinedInExtensionOidClass() {
        Assert.AreEqual("1.3.6.1.5.5.7.2.1", X509ExtensionOid.PolicyQualifierCps);
        Assert.AreEqual("1.3.6.1.5.5.7.2.2", X509ExtensionOid.PolicyQualifierUserNotice);
    }

    // encoding
    [TestMethod]
    public void EncodeUrlProducesExactBytes() {
        var q = new X509PolicyQualifier("http://a");

        Assert.AreEqual(X509PolicyQualifierType.CpsUrl, q.Type);
        Assert.AreEqual(X509ExtensionOid.PolicyQualifierCps, q.QualifierId.Value);
        Assert.AreEqual("http://a", q.PolicyUrlString);
        Assert.AreSequenceEqual(cps(_urlA), q.Encode());
    }
    [TestMethod]
    public void EncodeUrlDoesNotNormalizeString() {
        const String url = "HTTP://Example.COM/A b";

        var q = new X509PolicyQualifier(url);
        var decoded = new X509PolicyQualifier(q.Encode());

        Assert.AreEqual(url, q.PolicyUrlString);
        Assert.AreEqual(url, decoded.PolicyUrlString);
    }
    [TestMethod]
    public void EncodeNoticeTextOnly() {
        var q = new X509PolicyQualifier("Hi", null);

        Assert.AreEqual(X509PolicyQualifierType.UserNotice, q.Type);
        Assert.AreEqual(X509ExtensionOid.PolicyQualifierUserNotice, q.QualifierId.Value);
        Assert.AreEqual("Hi", q.NoticeText);
        Assert.IsNull(q.NoticeReference);
        Assert.HasCount(0, q.NoticeNumbers);
        Assert.AreEqual(0, q.NoticeNumber);
        Assert.AreSequenceEqual(notice(_textHi), q.Encode());
    }
    [TestMethod]
    public void EncodeNoticeReferenceOnlyUsesDefaultNumber() {
        var q = new X509PolicyQualifier(null, "Org");

        Assert.IsNull(q.NoticeText);
        Assert.AreEqual("Org", q.NoticeReference);
        Assert.AreSequenceEqual(new[] { 1 }, q.NoticeNumbers.ToArray());
        Assert.AreEqual(1, q.NoticeNumber);
        Assert.AreSequenceEqual(notice(_orgRef), q.Encode());
    }
    [TestMethod]
    public void EncodeNoticeTextAndReferenceAreSiblings() {
        var q = new X509PolicyQualifier("Hi", "Org");

        // explicitText follows noticeRef inside UserNotice, not inside noticeRef
        Assert.AreSequenceEqual(notice(_orgRef, _textHi), q.Encode());
    }
    [TestMethod]
    public void EncodeNoticeNumbers() {
        var q = new X509PolicyQualifier(null, "Org", [2, 3]);

        Assert.AreSequenceEqual(new[] { 2, 3 }, q.NoticeNumbers.ToArray());
        Assert.AreEqual(2, q.NoticeNumber);
        Byte[] expectedRef = [0x30, 0x0D, 0x0C, 0x03, 0x4F, 0x72, 0x67, 0x30, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03];
        Assert.AreSequenceEqual(notice(expectedRef), q.Encode());
    }
    [TestMethod]
    public void EncodeEmptyNoticeNumbers() {
        var q = new X509PolicyQualifier(null, "Org", []);

        Assert.HasCount(0, q.NoticeNumbers);
        Assert.AreEqual(0, q.NoticeNumber);
        Byte[] expectedRef = [0x30, 0x07, 0x0C, 0x03, 0x4F, 0x72, 0x67, 0x30, 0x00];
        Assert.AreSequenceEqual(notice(expectedRef), q.Encode());
    }
    [TestMethod]
    public void EncodeNonAsciiTextUsesUtf8() {
        var q = new X509PolicyQualifier("Привет", null);

        Assert.AreEqual("Привет", new X509PolicyQualifier(q.Encode()).NoticeText);
        // UTF8String tag
        Assert.AreEqual(0x0C, q.Encode()[_noticeOid.Length + 4]);
    }
    [TestMethod]
    public void EncodeLengthLimitIs200Characters() {
        var ok = new X509PolicyQualifier(new String('a', 200), new String('b', 200));
        // a surrogate pair is one character
        var emoji = new X509PolicyQualifier(String.Concat(Enumerable.Repeat("😀", 200)), null);

        Assert.AreEqual(200, ok.NoticeText!.Length);
        Assert.AreEqual(400, emoji.NoticeText!.Length);
        var ex1 = Assert.ThrowsExactly<ArgumentException>(() => new X509PolicyQualifier(new String('a', 201), null));
        Assert.AreEqual("noticeText", ex1.ParamName);
        var ex2 = Assert.ThrowsExactly<ArgumentException>(() => new X509PolicyQualifier(null, new String('a', 201)));
        Assert.AreEqual("noticeRef", ex2.ParamName);
    }
    [TestMethod]
    public void CtorArgumentErrors() {
        Assert.ThrowsExactly<ArgumentNullException>(() => new X509PolicyQualifier((String)null!));
        Assert.ThrowsExactly<ArgumentException>(() => new X509PolicyQualifier(String.Empty));
        Assert.ThrowsExactly<ArgumentException>(() => new X509PolicyQualifier("http://пример.рф"));
        Assert.ThrowsExactly<ArgumentException>(() => new X509PolicyQualifier(null, null));
        Assert.ThrowsExactly<ArgumentException>(() => new X509PolicyQualifier(String.Empty, String.Empty));
        var ex = Assert.ThrowsExactly<ArgumentException>(() => new X509PolicyQualifier("Hi", null, [1]));
        Assert.AreEqual("noticeNumbers", ex.ParamName);
    }

    // PolicyUrl is obsolete and best effort
    [TestMethod]
    public void PolicyUrlIsSetWhenValidAndNullOtherwise() {
#pragma warning disable CS0618
        var valid = new X509PolicyQualifier("http://example.com/cps");
        var invalid = new X509PolicyQualifier("not a uri");
        var decodedInvalid = new X509PolicyQualifier(invalid.Encode());

        Assert.AreEqual("http://example.com/cps", valid.PolicyUrl!.AbsoluteUri);
        Assert.IsNull(invalid.PolicyUrl);
        Assert.IsNull(decodedInvalid.PolicyUrl);
#pragma warning restore CS0618
        Assert.AreEqual("not a uri", invalid.PolicyUrlString);
        Assert.AreEqual("not a uri", decodedInvalid.PolicyUrlString);
    }

    // decoding
    [TestMethod]
    public void DecodeUrl() {
        Byte[] raw = cps(_urlA);

        var q = new X509PolicyQualifier(raw);

        Assert.AreEqual(X509PolicyQualifierType.CpsUrl, q.Type);
        Assert.AreEqual(X509ExtensionOid.PolicyQualifierCps, q.QualifierId.Value);
        Assert.AreEqual("http://a", q.PolicyUrlString);
        Assert.AreSequenceEqual(raw, q.Encode());
    }
    [TestMethod]
    public void DecodeUrlKeepsTrailingSpaces() {
        var q = new X509PolicyQualifier(cps([0x16, 0x03, 0x61, 0x62, 0x20]));

        Assert.AreEqual("ab ", q.PolicyUrlString);
    }
    [TestMethod]
    public void DecodeFullNotice() {
        var q = new X509PolicyQualifier(notice(_orgRef, _textHi));

        Assert.AreEqual(X509PolicyQualifierType.UserNotice, q.Type);
        Assert.AreEqual("Org", q.NoticeReference);
        Assert.AreEqual("Hi", q.NoticeText);
        Assert.AreSequenceEqual(new[] { 1 }, q.NoticeNumbers.ToArray());
    }
    [TestMethod]
    public void DecodeNoticeWithSeveralNumbers() {
        Byte[] noticeRef = [0x30, 0x0D, 0x0C, 0x03, 0x4F, 0x72, 0x67, 0x30, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03];

        var q = new X509PolicyQualifier(notice(noticeRef));

        Assert.AreSequenceEqual(new[] { 2, 3 }, q.NoticeNumbers.ToArray());
        Assert.AreEqual(2, q.NoticeNumber);
        Assert.IsNull(q.NoticeText);
    }
    [TestMethod]
    public void DecodeEmptyNoticeIsValid() {
        var q = new X509PolicyQualifier(notice());

        Assert.AreEqual(X509PolicyQualifierType.UserNotice, q.Type);
        Assert.IsNull(q.NoticeReference);
        Assert.IsNull(q.NoticeText);
        Assert.HasCount(0, q.NoticeNumbers);
    }
    [TestMethod]
    [DataRow(new Byte[] { 0x16, 0x02, 0x48, 0x69 }, DisplayName = "IA5String")]
    [DataRow(new Byte[] { 0x1A, 0x02, 0x48, 0x69 }, DisplayName = "VisibleString")]
    [DataRow(new Byte[] { 0x1E, 0x04, 0x00, 0x48, 0x00, 0x69 }, DisplayName = "BMPString")]
    [DataRow(new Byte[] { 0x0C, 0x02, 0x48, 0x69 }, DisplayName = "UTF8String")]
    public void DecodeAcceptsAllDisplayTextTypes(Byte[] text) {
        Byte[] raw = notice(text);

        var q = new X509PolicyQualifier(raw);

        Assert.AreEqual("Hi", q.NoticeText);
        // decoded object keeps the original encoding
        Assert.AreSequenceEqual(raw, q.Encode());
    }
    [TestMethod]
    public void DecodeAcceptsAllDisplayTextTypesInReference() {
        Byte[] noticeRef = [0x30, 0x0A, 0x1E, 0x06, 0x00, 0x4F, 0x00, 0x72, 0x00, 0x67, 0x30, 0x00];

        var q = new X509PolicyQualifier(notice(noticeRef));

        Assert.AreEqual("Org", q.NoticeReference);
    }
    [TestMethod]
    public void DecodeDoesNotEnforceLengthLimit() {
        Byte[] longText = [0x0C, 0x81, 0xC9, .. Enumerable.Repeat((Byte)0x61, 201)];
        // lengths above 127 need the long form
        Byte[] userNotice = [0x30, 0x81, 0xCC, .. longText];
        Byte[] raw = [0x30, 0x81, 0xD9, .. _noticeOid, .. userNotice];

        var q = new X509PolicyQualifier(raw);

        Assert.AreEqual(201, q.NoticeText!.Length);
    }
    [TestMethod]
    public void DecodeUnknownQualifierIsPreserved() {
        Byte[] raw = [0x30, 0x09, 0x06, 0x02, 0x2A, 0x03, 0x04, 0x03, 0xAA, 0xBB, 0xCC];

        var q = new X509PolicyQualifier(raw);

        Assert.AreEqual(X509PolicyQualifierType.Unknown, q.Type);
        Assert.AreEqual("1.2.3", q.QualifierId.Value);
        Assert.IsNull(q.PolicyUrlString);
        Assert.IsNull(q.NoticeText);
        Assert.IsNull(q.NoticeReference);
        Assert.AreEqual(0, q.NoticeNumber);
        Assert.AreSequenceEqual(raw, q.Encode());
    }
    [TestMethod]
    [DataRow(new Byte[] { 0x31, 0x0C, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x02 }, DisplayName = "wrong outer tag")]
    [DataRow(new Byte[] { 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x01 }, DisplayName = "qualifier is missing")]
    [DataRow(new Byte[] { 0x30, 0x06, 0x02, 0x01, 0x01, 0x0C, 0x01, 0x61 }, DisplayName = "first element is not an OID")]
    [DataRow(new Byte[] { 0x30, 0x04, 0x06, 0x00, 0x04, 0x00 }, DisplayName = "empty OID content")]
    [DataRow(new Byte[] { 0x30, 0x14, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x01, 0x16, 0x08, 0x68, 0x74, 0x74, 0x70, 0x3A, 0x2F, 0x2F, 0x61, 0x00 }, DisplayName = "trailing byte")]
    [DataRow(new Byte[] { 0x30, 0x14, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x01, 0x16, 0x08, 0x68, 0x74 }, DisplayName = "truncated")]
    [DataRow(new Byte[] { 0x30, 0x16, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x01, 0x16, 0x08, 0x68, 0x74, 0x74, 0x70, 0x3A, 0x2F, 0x2F, 0x61, 0x05, 0x00 }, DisplayName = "third element")]
    [DataRow(new Byte[] { 0x30, 0x0D, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x01, 0x02, 0x01, 0x01 }, DisplayName = "CPS is not a string")]
    [DataRow(new Byte[] { 0x30, 0x0D, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x02, 0x0C, 0x01, 0x61 }, DisplayName = "user notice is not a sequence")]
    [DataRow(new Byte[] { 0x30, 0x10, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x02, 0x30, 0x04, 0x13, 0x02, 0x48, 0x69 }, DisplayName = "explicit text is PrintableString")]
    [DataRow(new Byte[] { 0x30, 0x13, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x02, 0x30, 0x07, 0x30, 0x05, 0x0C, 0x03, 0x4F, 0x72, 0x67 }, DisplayName = "notice reference without numbers")]
    [DataRow(new Byte[] { 0x30, 0x18, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x02, 0x30, 0x0C, 0x30, 0x0A, 0x0C, 0x03, 0x4F, 0x72, 0x67, 0x30, 0x03, 0x0C, 0x01, 0x61 }, DisplayName = "notice number is not INTEGER")]
    [DataRow(new Byte[] { 0x30, 0x1C, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x02, 0x30, 0x10, 0x30, 0x0E, 0x0C, 0x03, 0x4F, 0x72, 0x67, 0x30, 0x07, 0x02, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00 }, DisplayName = "notice number does not fit Int32")]
    public void DecodeInvalidStructureThrows(Byte[] rawData) {
        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new X509PolicyQualifier(rawData));
    }
    [TestMethod]
    public void DecodeRejectsEmptyInput() {
        Assert.ThrowsExactly<ArgumentException>(() => new X509PolicyQualifier(ReadOnlyMemory<Byte>.Empty));
        Assert.ThrowsExactly<ArgumentException>(() => new X509PolicyQualifier((Byte[])null!));
    }
    [TestMethod]
    public void DecodeCopiesSourceData() {
        Byte[] source = cps(_urlA);
        var q = new X509PolicyQualifier(source.AsMemory());

        source[source.Length - 1] = 0x62;

        Assert.AreEqual("http://a", q.PolicyUrlString);
        Assert.AreSequenceEqual(cps(_urlA), q.Encode());
    }

    // round trip and immutability
    [TestMethod]
    public void CreatedObjectsRoundTrip() {
        var urlQ = new X509PolicyQualifier("http://example.com/cps");
        var noticeQ = new X509PolicyQualifier("Text", "Org", [4, 5, 6]);

        var url2 = new X509PolicyQualifier(urlQ.Encode());
        var notice2 = new X509PolicyQualifier(noticeQ.Encode());

        Assert.AreEqual(urlQ.PolicyUrlString, url2.PolicyUrlString);
        Assert.AreEqual("Text", notice2.NoticeText);
        Assert.AreEqual("Org", notice2.NoticeReference);
        Assert.AreSequenceEqual(new[] { 4, 5, 6 }, notice2.NoticeNumbers.ToArray());
    }
    [TestMethod]
    public void ReturnedValuesAreCopies() {
        var q = new X509PolicyQualifier("Text", "Org", [4, 5]);

        q.Encode()[0] = 0xFF;
        ((Int32[])q.NoticeNumbers)[0] = 99;

        Assert.AreEqual(0x30, q.Encode()[0]);
        Assert.AreEqual(4, q.NoticeNumber);
        // Oid is mutable on some frameworks, so a new instance is returned every time
        Assert.AreNotSame(q.QualifierId, q.QualifierId);
        Assert.AreEqual(X509ExtensionOid.PolicyQualifierUserNotice, q.QualifierId.Value);
    }
    [TestMethod]
    public void NoticeNumbersAreCopiedFromCaller() {
        List<Int32> numbers = [7];
        var q = new X509PolicyQualifier(null, "Org", numbers);

        numbers[0] = 8;

        Assert.AreEqual(7, q.NoticeNumber);
    }
}