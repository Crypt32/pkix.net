using System;
using System.Collections.Generic;
using SysadminsLV.Asn1Parser;

namespace SysadminsLV.PKI.Cryptography.X509Certificates;

/// <summary>
/// Represents a collection of <see cref="X509PolicyQualifier"/> objects.
/// </summary>
public class X509PolicyQualifierCollection : BasicCollection<X509PolicyQualifier> {
    /// <inheritdoc />
    public X509PolicyQualifierCollection() { }
    /// <inheritdoc />
    public X509PolicyQualifierCollection(IEnumerable<X509PolicyQualifier> collection) : base(collection) { }

    /// <summary>
    /// Encodes the collection to an ASN.1-encoded <strong>SEQUENCE OF</strong> <see cref="X509PolicyQualifier"/> structures.
    /// </summary>
    /// <returns>ASN.1-encoded byte array.</returns>
    /// <exception cref="InvalidOperationException">The collection is empty or contains a null element.</exception>
    public Byte[] Encode() {
        // SEQUENCE SIZE (1..MAX) OF
        if (InternalList.Count == 0) {
            throw new InvalidOperationException("The collection must contain at least one policy qualifier.");
        }
        var builder = Asn1Builder.Create();
        foreach (X509PolicyQualifier qualifier in InternalList) {
            if (qualifier == null) {
                throw new InvalidOperationException("The collection contains a null element.");
            }
            builder.AddDerData(qualifier.Encode());
        }

        return builder.GetEncoded();
    }
    /// <summary>
    /// Decodes ASN.1-encoded <strong>SEQUENCE OF</strong> <see cref="X509PolicyQualifier"/> structures and replaces
    /// current collection content with the decoded items. If decoding fails, the collection is not modified.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded memory block. A <see cref="Byte"/> array converts implicitly.</param>
    /// <exception cref="ArgumentException"><strong>rawData</strong> is empty (or a null array).</exception>
    /// <exception cref="Asn1InvalidTagException">
    /// The data in the <strong>rawData</strong> parameter is not a valid non-empty sequence of policy qualifiers.
    /// </exception>
    public void Decode(ReadOnlyMemory<Byte> rawData) {
        if (rawData.IsEmpty) {
            throw new ArgumentException("Value cannot be empty.", nameof(rawData));
        }
        var qualifiers = new List<X509PolicyQualifier>();
        // the parser may report an overrunning inner element with a different exception type
        try {
            var asn = new Asn1Reader(rawData);
            // reader trims input to the outer element, so compare lengths to reject trailing bytes
            if (asn.Tag != 0x30 || asn.TagLength != rawData.Length) {
                throw new Asn1InvalidTagException(asn.Offset);
            }
            // SIZE (1..MAX): empty sequence is not valid
            if (!asn.MoveNext()) {
                throw new Asn1InvalidTagException(asn.Offset);
            }
            do {
                qualifiers.Add(new X509PolicyQualifier(asn.GetTagRawDataAsMemory()));
            } while (asn.MoveNextSibling());
        } catch (Exception ex) when (ex is not Asn1InvalidTagException) {
            throw new Asn1InvalidTagException(0);
        }

        InternalList.Clear();
        InternalList.AddRange(qualifiers);
    }
}