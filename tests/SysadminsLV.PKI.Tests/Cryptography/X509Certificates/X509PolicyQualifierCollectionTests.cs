using System;
using System.Linq;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.PKI.Cryptography.X509Certificates;

namespace SysadminsLV.PKI.Tests.Cryptography.X509Certificates;

[TestClass]
public class X509PolicyQualifierCollectionTests {
    // CPS "http://a"
    static readonly Byte[] _cps = [
        0x30, 0x14, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x01,
        0x16, 0x08, 0x68, 0x74, 0x74, 0x70, 0x3A, 0x2F, 0x2F, 0x61
    ];
    // user notice with explicit text "Hi"
    static readonly Byte[] _notice = [
        0x30, 0x10, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x02,
        0x30, 0x04, 0x0C, 0x02, 0x48, 0x69
    ];
    static readonly Byte[] _both = [0x30, (Byte)(_cps.Length + _notice.Length), .. _cps, .. _notice];

    [TestMethod]
    public void EncodeProducesExactBytes() {
        var collection = new X509PolicyQualifierCollection([new X509PolicyQualifier("http://a"), new X509PolicyQualifier("Hi", null)]);

        Assert.AreSequenceEqual(_both, collection.Encode());
    }
    [TestMethod]
    public void EncodeDoesNotChangeQualifiers() {
        var first = new X509PolicyQualifier(null, "Org", [7]);
        var second = new X509PolicyQualifier(null, "Org", [9]);
        var collection = new X509PolicyQualifierCollection([first, second]);

        collection.Encode();

        Assert.AreEqual(7, first.NoticeNumber);
        Assert.AreEqual(9, second.NoticeNumber);
    }
    [TestMethod]
    public void EncodeEmptyThrows() {
        Assert.ThrowsExactly<InvalidOperationException>(() => new X509PolicyQualifierCollection().Encode());
    }
    [TestMethod]
    public void EncodeNullElementThrows() {
        var collection = new X509PolicyQualifierCollection([new X509PolicyQualifier("http://a"), null!]);

        Assert.ThrowsExactly<InvalidOperationException>(() => collection.Encode());
    }
    [TestMethod]
    public void DecodeValid() {
        var collection = new X509PolicyQualifierCollection();

        collection.Decode(_both);

        Assert.HasCount(2, collection);
        Assert.AreEqual(X509PolicyQualifierType.CpsUrl, collection[0].Type);
        Assert.AreEqual("http://a", collection[0].PolicyUrlString);
        Assert.AreEqual(X509PolicyQualifierType.UserNotice, collection[1].Type);
        Assert.AreEqual("Hi", collection[1].NoticeText);
        Assert.AreSequenceEqual(_both, collection.Encode());
    }
    [TestMethod]
    public void DecodeKeepsUnknownQualifier() {
        Byte[] unknown = [0x30, 0x09, 0x06, 0x02, 0x2A, 0x03, 0x04, 0x03, 0xAA, 0xBB, 0xCC];
        Byte[] raw = [0x30, (Byte)(_cps.Length + unknown.Length), .. _cps, .. unknown];
        var collection = new X509PolicyQualifierCollection();

        collection.Decode(raw);

        Assert.HasCount(2, collection);
        Assert.AreEqual(X509PolicyQualifierType.Unknown, collection[1].Type);
        Assert.AreSequenceEqual(raw, collection.Encode());
    }
    [TestMethod]
    public void DecodeReplacesExistingContent() {
        var collection = new X509PolicyQualifierCollection([new X509PolicyQualifier("http://old")]);

        collection.Decode(_both);

        Assert.HasCount(2, collection);
        Assert.AreEqual("http://a", collection[0].PolicyUrlString);
    }
    [TestMethod]
    [DataRow(new Byte[] { 0x30, 0x00 }, DisplayName = "empty sequence (SIZE 1..MAX)")]
    [DataRow(new Byte[] { 0x31, 0x03, 0x02, 0x01, 0x01 }, DisplayName = "wrong outer tag")]
    [DataRow(new Byte[] { 0x02, 0x01, 0x01 }, DisplayName = "not a sequence")]
    [DataRow(new Byte[] { 0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x01 }, DisplayName = "element is not a qualifier")]
    [DataRow(new Byte[] { 0x30, 0x14, 0x30, 0x0A, 0x06, 0x08 }, DisplayName = "truncated")]
    public void DecodeInvalidStructureThrows(Byte[] rawData) {
        var collection = new X509PolicyQualifierCollection();

        Assert.ThrowsExactly<Asn1InvalidTagException>(() => collection.Decode(rawData));
    }
    [TestMethod]
    public void DecodeRejectsTrailingBytes() {
        Byte[] raw = [.. _both, 0x00];

        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new X509PolicyQualifierCollection().Decode(raw));
    }
    [TestMethod]
    public void FailedDecodeLeavesCollectionUnchanged() {
        var collection = new X509PolicyQualifierCollection([new X509PolicyQualifier("http://old")]);
        // second element is invalid
        Byte[] raw = [0x30, (Byte)(_cps.Length + 5), .. _cps, 0x30, 0x03, 0x02, 0x01, 0x01];

        Assert.ThrowsExactly<Asn1InvalidTagException>(() => collection.Decode(raw));

        Assert.HasCount(1, collection);
        Assert.AreEqual("http://old", collection[0].PolicyUrlString);
    }
    [TestMethod]
    public void DecodeRejectsEmptyInput() {
        var collection = new X509PolicyQualifierCollection();

        Assert.ThrowsExactly<ArgumentException>(() => collection.Decode(ReadOnlyMemory<Byte>.Empty));
        Assert.ThrowsExactly<ArgumentException>(() => collection.Decode((Byte[])null!));
    }
    [TestMethod]
    public void DecodeCopiesSourceData() {
        Byte[] source = _both.ToArray();
        var collection = new X509PolicyQualifierCollection();
        collection.Decode(source);

        source[source.Length - 1] = 0x00;

        Assert.AreSequenceEqual(_both, collection.Encode());
    }
}