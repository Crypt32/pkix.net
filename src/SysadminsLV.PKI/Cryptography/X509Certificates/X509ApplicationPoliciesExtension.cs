﻿using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;

namespace SysadminsLV.PKI.Cryptography.X509Certificates;

/// <summary>
/// Represents a Microsoft proprietary <strong>Application Policies</strong> extension which is another
/// implementation of <strong>Enhanced Key Usage</strong> extension.
/// </summary>
/// <remarks>
/// <code>
/// ApplicationPolicies ::= SEQUENCE SIZE (1..MAX) OF ApplicationPolicy
/// ApplicationPolicy   ::= SEQUENCE { policyIdentifier OBJECT IDENTIFIER, policyQualifiers ... OPTIONAL }
/// </code>
/// Only policy identifiers are supported. Creating an extension rejects malformed OIDs; decoding accepts any OID value and
/// ignores policy qualifiers if present. Duplicated OIDs are accepted: neither RFC 5280 (for EKU) nor the syntax forbids them.
/// </remarks>
public sealed class X509ApplicationPoliciesExtension : X509Extension {
    static readonly Oid _oid = new(X509ExtensionOid.ApplicationPolicies);
    readonly List<String> _policies = [];

    /// <summary>
    /// Initializes a new instance of the <strong>X509ApplicationPoliciesExtension</strong> class.
    /// </summary>
    public X509ApplicationPoliciesExtension() { Oid = _oid; }
    /// <summary>
    /// Initializes a new instance of the <strong>X509ApplicationPoliciesExtension</strong> class using an
    /// <see cref="AsnEncodedData"/> object and a value that identifies whether the extension is critical.
    /// </summary>
    /// <param name="applicationPolicies">The encoded data to use to create the extension.</param>
    /// <param name="critical"><strong>True</strong> if the extension is critical; otherwise, <strong>False</strong>.</param>
    /// <exception cref="ArgumentNullException"><strong>applicationPolicies</strong> parameter is null.</exception>
    /// <exception cref="ArgumentException">The encoded data is empty.</exception>
    /// <exception cref="Asn1InvalidTagException">
    /// The data in the <strong>applicationPolicies</strong> parameter is not valid extension value.
    /// </exception>
    public X509ApplicationPoliciesExtension(AsnEncodedData applicationPolicies, Boolean critical)
        : this(getRawData(applicationPolicies), critical) { }
    /// <summary>
    /// Initializes a new instance of the <strong>X509ApplicationPoliciesExtension</strong> class from
    /// ASN.1-encoded extension value and a value that identifies whether the extension is critical.
    /// </summary>
    /// <param name="applicationPolicies">ASN.1-encoded extension value. A <see cref="Byte"/> array converts implicitly.</param>
    /// <param name="critical"><strong>True</strong> if the extension is critical; otherwise, <strong>False</strong>.</param>
    /// <exception cref="ArgumentException"><strong>applicationPolicies</strong> is empty (or a null array).</exception>
    /// <exception cref="Asn1InvalidTagException">
    /// The data in the <strong>applicationPolicies</strong> parameter is not valid extension value.
    /// </exception>
    public X509ApplicationPoliciesExtension(ReadOnlyMemory<Byte> applicationPolicies, Boolean critical)
        : base(_oid, copyNonEmpty(applicationPolicies), critical) {
        decode(applicationPolicies);
    }
    /// <summary>
    /// Initializes a new instance of the <strong>X509ApplicationPoliciesExtension</strong> class from an array of application
    /// policy object identifiers (OID) and a value that identifies whether the extension is critical.
    /// </summary>
    /// <param name="applicationPolicies">A collection of application policy OIDs.</param>
    /// <param name="critical"><strong>True</strong> if the extension is critical; otherwise, <strong>False</strong>.</param>
    /// <exception cref="ArgumentNullException"><strong>applicationPolicies</strong> parameter is null.</exception>
    /// <exception cref="ArgumentException">
    /// <strong>applicationPolicies</strong> is empty, contains a null element, or contains an empty or malformed OID value.
    /// </exception>
    public X509ApplicationPoliciesExtension(OidCollection applicationPolicies, Boolean critical) {
        if (applicationPolicies is null) {
            throw new ArgumentNullException(nameof(applicationPolicies));
        }
        if (applicationPolicies.Count == 0) {
            throw new ArgumentException("At least one application policy is required.", nameof(applicationPolicies));
        }
        var policies = new List<String>();
        foreach (Oid? policy in applicationPolicies) {
            if (policy is null) {
                throw new ArgumentException("The collection contains a null element.", nameof(applicationPolicies));
            }
            if (!OidSyntax.IsValid(policy.Value)) {
                throw new ArgumentException($"'{policy.Value}' is not a valid object identifier.", nameof(applicationPolicies));
            }
            policies.Add(policy.Value!);
        }
        var builder = Asn1Builder.Create();
        foreach (String policy in policies) {
            builder.AddSequence(x => x.AddObjectIdentifier(new Oid(policy)));
        }
        RawData = builder.GetEncoded();
        Oid = _oid;
        Critical = critical;
        _policies.AddRange(policies);
    }

    /// <summary>
    /// Gets a collection of application policy object identifiers associated with extension.
    /// </summary>
    /// <remarks>Each call returns a new collection of new <see cref="Oid"/> objects.</remarks>
    public OidCollection ApplicationPolicies {
        get {
            var retValue = new OidCollection();
            foreach (String policy in _policies) {
                retValue.Add(new Oid(policy));
            }

            return retValue;
        }
    }

    void decode(ReadOnlyMemory<Byte> rawData) {
        var policies = new List<String>();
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
                if (asn.Tag != 0x30) {
                    throw new Asn1InvalidTagException(asn.Offset);
                }
                Asn1Reader item = asn.GetReader();
                item.MoveNextAndExpectTags(Asn1Type.OBJECT_IDENTIFIER);
                if (item.PayloadLength == 0) {
                    throw new Asn1InvalidTagException(item.Offset);
                }
                policies.Add(new Asn1ObjectIdentifier(item).Value.Value!);
                // policy qualifiers are not supported and are ignored, but they must be a SEQUENCE
                if (item.MoveNextSibling()) {
                    if (item.Tag != 0x30) {
                        throw new Asn1InvalidTagException(item.Offset);
                    }
                    item.ThrowIfHasNextSibling();
                }
            } while (asn.MoveNextSibling());
        } catch (Exception ex) when (ex is not Asn1InvalidTagException) {
            throw new Asn1InvalidTagException(0);
        }
        _policies.AddRange(policies);
    }
    // null check must happen before the base constructor dereferences the argument
    static Byte[] getRawData(AsnEncodedData applicationPolicies) {
        if (applicationPolicies is null) {
            throw new ArgumentNullException(nameof(applicationPolicies));
        }

        return applicationPolicies.RawData;
    }
    static Byte[] copyNonEmpty(ReadOnlyMemory<Byte> applicationPolicies) {
        if (applicationPolicies.IsEmpty) {
            throw new ArgumentException("Value cannot be empty.", nameof(applicationPolicies));
        }

        return applicationPolicies.ToArray();
    }
}
