using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;

namespace SysadminsLV.PKI.Cryptography.X509Certificates;

/// <summary>
/// Represents a single certificate policy which consists of an object identifier (OID) and optional qualifiers.
/// </summary>
/// <remarks>
/// <code>
/// PolicyInformation ::= SEQUENCE {
///     policyIdentifier   CertPolicyId,
///     policyQualifiers   SEQUENCE SIZE (1..MAX) OF PolicyQualifierInfo OPTIONAL }
/// </code>
/// Creating a policy requires a well-formed OID. Decoding does not check the OID value beyond the ASN.1 syntax.
/// </remarks>
public class X509CertificatePolicy {
    readonly X509PolicyQualifierCollection _qualifiers = [];
    readonly String _policyOid;

    /// <summary>
    /// Initializes a new instance of the <see cref="X509CertificatePolicy"/> class from a string that represents a
    /// policy OID value.
    /// </summary>
    /// <param name="policyOid">A string that represents certificate policy OID value.</param>
    /// <exception cref="ArgumentNullException"><strong>policyOid</strong> parameter is null.</exception>
    /// <exception cref="ArgumentException"><strong>policyOid</strong> is empty or is not a valid OID value.</exception>
    public X509CertificatePolicy(String policyOid) {
        if (policyOid is null) {
            throw new ArgumentNullException(nameof(policyOid));
        }
        if (!isValidOid(policyOid)) {
            throw new ArgumentException("The value is not a valid object identifier.", nameof(policyOid));
        }
        _policyOid = policyOid;
    }
    /// <summary>
    /// Initializes a new instance of the <see cref="X509CertificatePolicy"/> class from a string that represents a
    /// policy OID value and a collection of policy qualifiers that are associated with the specified policy OID.
    /// </summary>
    /// <param name="policyOid">A string that represents certificate policy OID value.</param>
    /// <param name="qualifiers">A collection of policy qualifiers. The collection is copied.</param>
    /// <exception cref="ArgumentNullException">
    /// <strong>policyOid</strong> and/or <strong>qualifiers</strong> parameter is null.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// <strong>policyOid</strong> is empty or is not a valid OID value, or <strong>qualifiers</strong> contains a null element.
    /// </exception>
    public X509CertificatePolicy(String policyOid, X509PolicyQualifierCollection qualifiers) : this(policyOid) {
        if (qualifiers is null) {
            throw new ArgumentNullException(nameof(qualifiers));
        }
        foreach (X509PolicyQualifier qualifier in qualifiers) {
            if (qualifier is null) {
                throw new ArgumentException("The collection contains a null element.", nameof(qualifiers));
            }
        }
        _qualifiers.AddRange(qualifiers);
    }
    /// <summary>
    /// Initializes a new instance of the <see cref="X509CertificatePolicy"/> class from a ASN.1-encoded memory block.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded certificate policy. A <see cref="Byte"/> array converts implicitly.</param>
    /// <exception cref="ArgumentException"><strong>rawData</strong> is empty (or a null array).</exception>
    /// <exception cref="Asn1InvalidTagException">
    /// The data in the <strong>rawData</strong> parameter is not valid certificate policy.
    /// </exception>
    public X509CertificatePolicy(ReadOnlyMemory<Byte> rawData) {
        if (rawData.IsEmpty) {
            throw new ArgumentException("Value cannot be empty.", nameof(rawData));
        }
        // the parser may report an overrunning inner element with a different exception type
        try {
            var asn = new Asn1Reader(rawData);
            // reader trims input to the outer element, so compare lengths to reject trailing bytes
            if (asn.Tag != 0x30 || asn.TagLength != rawData.Length) {
                throw new Asn1InvalidTagException(asn.Offset);
            }
            asn.MoveNextAndExpectTags(Asn1Type.OBJECT_IDENTIFIER);
            if (asn.PayloadLength == 0) {
                throw new Asn1InvalidTagException(asn.Offset);
            }
            _policyOid = new Asn1ObjectIdentifier(asn).Value.Value!;
            if (asn.MoveNextSibling()) {
                // SIZE (1..MAX) is checked by the collection
                if (asn.Tag != 0x30) {
                    throw new Asn1InvalidTagException(asn.Offset);
                }
                _qualifiers.Decode(asn.GetTagRawDataAsMemory());
                asn.ThrowIfHasNextSibling();
            }
        } catch (Exception ex) when (ex is not Asn1InvalidTagException) {
            throw new Asn1InvalidTagException(0);
        }
    }

    /// <summary>
    /// Gets certificate policy object identifier (OID).
    /// </summary>
    /// <remarks>Each call returns a new <see cref="Oid"/> object.</remarks>
    public Oid PolicyOid => new(_policyOid);
    /// <summary>
    /// Gets a copy of the collection of optional certificate policy qualifiers.
    /// </summary>
    public X509PolicyQualifierCollection PolicyQualifiers => new(_qualifiers);

    /// <summary>
    /// Adds policy qualifier to a <see cref="PolicyQualifiers"/> collection.
    /// </summary>
    /// <param name="policy">A policy qualifier to add.</param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>policy</strong> parameter is null.
    /// </exception>
    public void Add(X509PolicyQualifier policy) {
        if (policy is null) {
            throw new ArgumentNullException(nameof(policy));
        }
        _qualifiers.Add(policy);
    }
    /// <summary>
    /// Removes policy qualifier from a <see cref="PolicyQualifiers"/> collection by using an item index in the collection.
    /// </summary>
    /// <param name="index">A zero-based item index in the collection.</param>
    /// <returns><strong>True</strong> if the policy qualifier is removed, otherwise <strong>False</strong>.</returns>
    public Boolean Remove(Int32 index) {
        if (index < 0 || index >= _qualifiers.Count) {
            return false;
        }
        _qualifiers.RemoveAt(index);

        return true;
    }
    /// <summary>
    /// Encodes certificate policy to an ASN.1-encoded byte array. Repeated calls return the same value.
    /// </summary>
    /// <returns>ASN.1-encoded byte array.</returns>
    public Byte[] Encode() {
        Asn1Builder builder = Asn1Builder.Create().AddObjectIdentifier(PolicyOid);
        // SEQUENCE SIZE (1..MAX) OF is OPTIONAL: omitted when there are no qualifiers
        if (_qualifiers.Count > 0) {
            builder.AddDerData(_qualifiers.Encode());
        }

        return builder.GetEncoded();
    }

    // dotted decimal, at least two arcs, first arc 0..2, second arc 0..39 under arcs 0 and 1
    static Boolean isValidOid(String oid) {
        String[] arcs = oid.Split('.');
        if (arcs.Length < 2) {
            return false;
        }
        var values = new List<Int64>();
        foreach (String arc in arcs) {
            if (arc.Length is 0 or > 18) {
                return false;
            }
            foreach (Char c in arc) {
                if (c is < '0' or > '9') {
                    return false;
                }
            }
            values.Add(Int64.Parse(arc));
        }

        return values[0] <= 2 && (values[0] == 2 || values[1] < 40);
    }
}
