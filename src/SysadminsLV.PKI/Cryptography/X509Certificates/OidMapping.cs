using System;
using System.Security.Cryptography;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;

namespace SysadminsLV.PKI.Cryptography.X509Certificates;

/// <summary>
/// Represents an object identifier (OID) mapping. OID mapping is used to map external OID from foreign
/// domain to its equivalent in the subject domain.
/// <para>
/// OID mapping is usually used in Certificate and Application Policies Mappings certificate extensions.
/// </para>
/// </summary>
public class OidMapping {
    readonly Oid _issuerOid;
    readonly Oid _subjectOid;

    /// <summary>
    /// Initializes a new instance of the <strong>OidMapping</strong> class from an Object Identifier pair.
    /// </summary>
    /// <param name="issuerOid">Represents an OID from external domain.</param>
    /// <param name="subjectOid">Represents a subject domain's equivalent OID.</param>
    /// <exception cref="ArgumentException">
    /// Either, <strong>issuerOid</strong> or <strong>subjectOid</strong> is empty or is not valid object identifier.
    /// </exception>
    /// <exception cref="ArgumentNullException">
    /// Either, <strong>issuerOid</strong> or <strong>subjectOid</strong> is null.
    /// </exception>
    public OidMapping(Oid issuerOid, Oid subjectOid) {
        if (issuerOid == null) {
            throw new ArgumentNullException(nameof(issuerOid));
        }
        if (subjectOid == null) {
            throw new ArgumentNullException(nameof(subjectOid));
        }
        if (String.IsNullOrEmpty(issuerOid.Value)) {
            throw new ArgumentException("Oid value cannot be empty.", nameof(issuerOid));
        }
        if (String.IsNullOrEmpty(subjectOid.Value)) {
            throw new ArgumentException("Oid value cannot be empty.", nameof(subjectOid));
        }
        // throws ArgumentException if OID syntax is invalid
        _ = encode(issuerOid, subjectOid);
        // private copies: Oid is mutable
        _issuerOid = new Oid(issuerOid.Value, issuerOid.FriendlyName);
        _subjectOid = new Oid(subjectOid.Value, subjectOid.FriendlyName);
    }
    /// <summary>
    /// Initializes a new instance of the <strong>OidMapping</strong> class from ASN.1-encoded
    /// <strong>SEQUENCE { issuerDomainPolicy OID, subjectDomainPolicy OID }</strong> structure.
    /// </summary>
    /// <param name="asnData">ASN.1-encoded memory block. A <see cref="Byte"/> array converts implicitly.</param>
    /// <exception cref="ArgumentException"><strong>asnData</strong> is empty (or a null array).</exception>
    /// <exception cref="Asn1InvalidTagException">Data is not a valid OID mapping structure.</exception>
    public OidMapping(ReadOnlyMemory<Byte> asnData) {
        if (asnData.IsEmpty) {
            throw new ArgumentException("Value cannot be empty.", nameof(asnData));
        }
        // the parser may report an overrunning inner element with a different exception type
        try {
            var asn = new Asn1Reader(asnData);
            // reader trims input to the outer element, so compare lengths to reject trailing bytes
            if (asn.Tag != 0x30 || asn.TagLength != asnData.Length) {
                throw new Asn1InvalidTagException(asn.Offset);
            }
            asn.MoveNextAndExpectTags(Asn1Type.OBJECT_IDENTIFIER);
            _issuerOid = readOid(asn);
            asn.MoveNextSiblingAndExpectTags(Asn1Type.OBJECT_IDENTIFIER);
            _subjectOid = readOid(asn);
            // exactly two OIDs
            asn.ThrowIfHasNextSibling();
        } catch (Exception ex) when (ex is not Asn1InvalidTagException) {
            throw new Asn1InvalidTagException(0);
        }
    }

    /// <summary>
    /// Object Identifier from external domain.
    /// </summary>
    public Oid IssuerDomainOid => new(_issuerOid.Value, _issuerOid.FriendlyName);
    /// <summary>
    /// a subject domain's equivalent object identifier.
    /// </summary>
    public Oid SubjectDomainOid => new(_subjectOid.Value, _subjectOid.FriendlyName);

    static Oid readOid(Asn1Reader asn) {
        // OID must have at least one content octet
        if (asn.PayloadLength == 0) {
            throw new Asn1InvalidTagException(asn.Offset);
        }

        return new Asn1ObjectIdentifier(asn).Value;
    }
    static Byte[] encode(Oid issuerOid, Oid subjectOid) {
        return Asn1Builder.Create()
            .AddObjectIdentifier(issuerOid)
            .AddObjectIdentifier(subjectOid)
            .GetEncoded();
    }

    /// <summary>
    /// Gets ASN.1-encoded byte array that represents OID mapping.
    /// </summary>
    /// <returns>ASN.1-encoded byte array.</returns>
    public Byte[] Encode() {
        return encode(_issuerOid, _subjectOid);
    }
    /// <summary>
    /// Gets textual representation of the current object.
    /// </summary>
    /// <param name="multiline">Specifies whether output is formatted in multiple lines.</param>
    /// <returns>Formatted string.</returns>
    public String Format(Boolean multiline) {
        return multiline
            ? $"Issuer Domain={_issuerOid.Format(false)}\r\nSubject Domain={_subjectOid.Format(false)}"
            : $"Issuer Domain={_issuerOid.Format(false)}, Subject Domain={_subjectOid.Format(false)}";
    }
}