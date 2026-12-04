using System;
using System.Collections.Generic;
using System.Linq;
using SysadminsLV.Asn1Parser;

namespace SysadminsLV.PKI.Cryptography.X509Certificates;

/// <summary>
/// Represents a collection of <see cref="X509CertificatePolicy"/> objects.
/// </summary>
public class X509CertificatePolicyCollection : BasicCollection<X509CertificatePolicy> {
    /// <inheritdoc />
    public X509CertificatePolicyCollection() { }
    /// <inheritdoc />
    public X509CertificatePolicyCollection(IEnumerable<X509CertificatePolicy> collection) : base(collection) { }

    /// <summary>
    /// Adds an <see cref="X509CertificatePolicy"/> object to the <see cref="X509CertificatePolicyCollection"/> object.
    /// </summary>
    /// <remarks>
    /// If the collection already contains a policy with the same OID, the policy is not added. Duplicated OIDs are
    /// not allowed when building a collection, but <see cref="Decode"/> keeps whatever the encoded data contains.
    /// </remarks>
    /// <param name="entry">The <see cref="X509CertificatePolicy"/> object to add to the collection.</param>
    /// <exception cref="ArgumentNullException"><strong>entry</strong> is null.</exception>
    public override void Add(X509CertificatePolicy entry) {
        if (entry is null) {
            throw new ArgumentNullException(nameof(entry));
        }

        if (InternalList.Any(item => item is not null && item.PolicyOid.Value == entry.PolicyOid.Value)) {
            return;
        }
        InternalList.Add(entry);
    }
    /// <summary>
    /// Encodes policy collection to a ASN.1-encoded byte array. Encoded byte array represents certificate policies extension value.
    /// </summary>
    /// <returns>ASN.1-encoded byte array.</returns>
    /// <exception cref="InvalidOperationException">The collection is empty or contains a null element.</exception>
    public Byte[] Encode() {
        // SEQUENCE SIZE (1..MAX) OF
        if (InternalList.Count == 0) {
            throw new InvalidOperationException("The collection must contain at least one certificate policy.");
        }
        var builder = Asn1Builder.Create();
        foreach (X509CertificatePolicy policy in InternalList) {
            if (policy is null) {
                throw new InvalidOperationException("The collection contains a null element.");
            }
            builder.AddDerData(policy.Encode());
        }

        return builder.GetEncoded();
    }
    /// <summary>
    /// Decodes a collection of certificate policies from a ASN.1-encoded memory block and replaces current
    /// collection content with the decoded items. If decoding fails, the collection is not modified.
    /// <para>
    /// The memory block in the <strong>rawData</strong> parameter must represent certificate policies extension value.
    /// </para>
    /// </summary>
    /// <param name="rawData">ASN.1-encoded memory block. A <see cref="Byte"/> array converts implicitly.</param>
    /// <exception cref="ArgumentException"><strong>rawData</strong> is empty (or a null array).</exception>
    /// <exception cref="Asn1InvalidTagException">
    /// The data in the <strong>rawData</strong> parameter is not a valid non-empty sequence of certificate policies.
    /// </exception>
    public void Decode(ReadOnlyMemory<Byte> rawData) {
        if (rawData.IsEmpty) {
            throw new ArgumentException("Value cannot be empty.", nameof(rawData));
        }
        var policies = new List<X509CertificatePolicy>();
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
                policies.Add(new X509CertificatePolicy(asn.GetTagRawDataAsMemory()));
            } while (asn.MoveNextSibling());
        } catch (Exception ex) when (ex is not Asn1InvalidTagException) {
            throw new Asn1InvalidTagException(0);
        }

        InternalList.Clear();
        InternalList.AddRange(policies);
    }

    /// <summary>
    /// Gets an <see cref="X509CertificatePolicy"/> object from the <see cref="X509CertificatePolicyCollection"/> object by policy's
    /// OID value or friendly name.
    /// </summary>
    /// <param name="oid">A string that represents a name or the value of specific policy.</param>
    /// <remarks>Use this property to retrieve an <see cref="X509CertificatePolicy"/> object from an <see cref="X509CertificatePolicyCollection"/>
    /// object if you know the OID name or value value of the <see cref="X509CertificatePolicy"/>
    /// object. You can use the <see cref="this[String]"/> property to retrieve an <see cref="X509CertificatePolicy"/> object if you know
    /// its location in the collection</remarks>
    /// <returns>An <see cref="X509CertificatePolicy"/> object, or null if there is no such policy.</returns>
    public X509CertificatePolicy? this[String oid] {
        get {
            return InternalList.FirstOrDefault(
                x => x is not null
                     && (String.Equals(x.PolicyOid.FriendlyName, oid, StringComparison.CurrentCultureIgnoreCase) || x.PolicyOid.Value == oid));
        }
    }
}
