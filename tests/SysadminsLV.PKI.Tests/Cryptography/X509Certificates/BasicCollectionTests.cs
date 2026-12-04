using System;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace SysadminsLV.PKI.Tests;

[TestClass]
public class BasicCollectionTests {
    sealed class TestCollection : BasicCollection<String> {
        public TestCollection() { }
        public TestCollection(System.Collections.Generic.IEnumerable<String> items) : base(items) { }
    }

    [TestMethod]
    public void AddNullThrows() {
        var collection = new TestCollection();

        var ex = Assert.ThrowsExactly<ArgumentNullException>(() => collection.Add(null!));

        Assert.AreEqual("item", ex.ParamName);
        Assert.HasCount(0, collection);
    }
    [TestMethod]
    public void InsertNullThrows() {
        var collection = new TestCollection(["a"]);

        Assert.ThrowsExactly<ArgumentNullException>(() => collection.Insert(0, null!));
        Assert.HasCount(1, collection);
    }
    [TestMethod]
    public void IndexerSetNullThrows() {
        var collection = new TestCollection(["a"]);

        Assert.ThrowsExactly<ArgumentNullException>(() => collection[0] = null!);
        Assert.AreEqual("a", collection[0]);
    }
    [TestMethod]
    public void AddRangeWithNullElementThrowsAndAddsNothing() {
        var collection = new TestCollection(["a"]);

        var ex = Assert.ThrowsExactly<ArgumentException>(() => collection.AddRange(["b", null!, "c"]));

        Assert.AreEqual("collection", ex.ParamName);
        Assert.HasCount(1, collection);
    }
    [TestMethod]
    public void AddRangeNullThrows() {
        Assert.ThrowsExactly<ArgumentNullException>(() => new TestCollection().AddRange(null!));
    }
    [TestMethod]
    public void CtorWithNullElementThrows() {
        var ex = Assert.ThrowsExactly<ArgumentException>(() => new TestCollection(["a", null!]));

        Assert.AreEqual("collection", ex.ParamName);
    }
    [TestMethod]
    public void CtorWithNullCollectionThrows() {
        Assert.ThrowsExactly<ArgumentNullException>(() => new TestCollection(null!));
    }
    [TestMethod]
    public void ValidItemsAreAccepted() {
        var collection = new TestCollection(["a"]);

        collection.Add("b");
        collection.Insert(0, "c");
        collection.AddRange(["d"]);
        collection[0] = "e";

        Assert.AreEqual("e,a,b,d", String.Join(",", collection));
    }
}
