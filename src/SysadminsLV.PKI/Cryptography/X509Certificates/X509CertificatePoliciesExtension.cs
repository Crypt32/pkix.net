using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SysadminsLV.Asn1Parser;

namespace SysadminsLV.PKI.Cryptography.X509Certificates;

/// <summary>
///		<strong>X509CertificatePoliciesExtension</strong> represents a X.509 Certificate Policies extension.
///		The certificate policies extension contains a sequence of one or more policy information terms, each
///		of which consists of an object identifier (OID) and optional qualifiers.
/// </summary>
/// <remarks>
/// Creating an extension from <see cref="X509CertificatePolicy"/> objects rejects duplicated policy OIDs.
/// Decoding an existing extension keeps whatever it contains and fails only on structural errors.
/// </remarks>
public sealed class X509CertificatePoliciesExtension : X509Extension {
    static readonly Oid _oid = new(X509ExtensionOid.CertificatePolicies);
    readonly X509CertificatePolicyCollection _policies = new();

    /// <summary>
    /// Initializes a new instance of the <strong>X509CertificatePoliciesExtension</strong> class.
    /// </summary>
    public X509CertificatePoliciesExtension() { Oid = _oid; }
    /// <summary>
    /// Initializes a new instance of the <strong>X509CertificatePoliciesExtension</strong> class using an
    /// <see cref="AsnEncodedData"/> object and a value that identifies whether the extension is critical.
    /// </summary>
    /// <param name="policies">The encoded data to use to create the extension.</param>
    /// <param name="critical"><strong>True</strong> if the extension is critical; otherwise, <strong>False</strong>.</param>
    /// <exception cref="ArgumentNullException"><strong>policies</strong> parameter is null.</exception>
    /// <exception cref="ArgumentException">The encoded data is empty.</exception>
    /// <exception cref="Asn1InvalidTagException">
    /// The data in the <strong>policies</strong> parameter is not valid extension value.
    /// </exception>
    public X509CertificatePoliciesExtension(AsnEncodedData policies, Boolean critical)
        : this(getRawData(policies), critical) { }
    /// <summary>
    /// Initializes a new instance of the <strong>X509CertificatePoliciesExtension</strong> class from
    /// ASN.1-encoded extension value and a value that identifies whether the extension is critical.
    /// </summary>
    /// <param name="policies">ASN.1-encoded extension value. A <see cref="Byte"/> array converts implicitly.</param>
    /// <param name="critical"><strong>True</strong> if the extension is critical; otherwise, <strong>False</strong>.</param>
    /// <exception cref="ArgumentException"><strong>policies</strong> is empty (or a null array).</exception>
    /// <exception cref="Asn1InvalidTagException">
    /// The data in the <strong>policies</strong> parameter is not valid extension value.
    /// </exception>
    public X509CertificatePoliciesExtension(ReadOnlyMemory<Byte> policies, Boolean critical)
        : base(_oid, copyNonEmpty(policies), critical) {
        // decoding is lenient: duplicates and special OIDs are kept as is
        _policies.Decode(policies);
    }
    /// <summary>
    /// Initializes a new instance of the <strong>X509CertificatePoliciesExtension</strong> class from a collection of
    /// certificate policies and a value that identifies whether the extension is critical.
    /// </summary>
    /// <param name="policies">A collection of certificate policies. The collection is copied.</param>
    /// <param name="critical"><strong>True</strong> if the extension is critical; otherwise, <strong>False</strong>.</param>
    /// <exception cref="ArgumentNullException"><strong>policies</strong> parameter is null.</exception>
    /// <exception cref="ArgumentException">
    /// <strong>policies</strong> is empty, contains a null element or contains duplicated policy OIDs.
    /// </exception>
    public X509CertificatePoliciesExtension(X509CertificatePolicyCollection policies, Boolean critical) {
        if (policies is null) {
            throw new ArgumentNullException(nameof(policies));
        }
        if (policies.Count == 0) {
            throw new ArgumentException("At least one certificate policy is required.", nameof(policies));
        }
        var oids = new HashSet<String>(StringComparer.Ordinal);
        foreach (X509CertificatePolicy policy in policies) {
            if (policy is null) {
                throw new ArgumentException("The collection contains a null element.", nameof(policies));
            }
            if (!oids.Add(policy.PolicyOid.Value!)) {
                throw new ArgumentException($"Duplicated policy OID '{policy.PolicyOid.Value}'.", nameof(policies));
            }
        }
        // copy: the collection must not be able to change the extension later
        var list = new X509CertificatePolicyCollection(policies);
        RawData = list.Encode();
        Oid = _oid;
        Critical = critical;
        _policies.AddRange(list);
    }

    /// <summary>
    /// Gets array of policies contained in the extension.
    /// </summary>
    public X509CertificatePolicyCollection Policies => new(_policies);

    // null check must happen before the base constructor dereferences the argument
    static Byte[] getRawData(AsnEncodedData policies) {
        if (policies is null) {
            throw new ArgumentNullException(nameof(policies));
        }

        return policies.RawData;
    }
    static Byte[] copyNonEmpty(ReadOnlyMemory<Byte> policies) {
        if (policies.IsEmpty) {
            throw new ArgumentException("Value cannot be empty.", nameof(policies));
        }

        return policies.ToArray();
    }
}
