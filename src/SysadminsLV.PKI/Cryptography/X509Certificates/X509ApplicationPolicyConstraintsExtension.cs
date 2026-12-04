using System;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;

namespace SysadminsLV.PKI.Cryptography.X509Certificates;

/// <summary>
/// Represents the X.509 Application Policy Constraints certificate extension. The policy constraints
/// extension can be used in certificates issued to CAs.The policy constraints extension constrains
/// path validation in two ways.  It can be used to prohibit policy mapping or require that each certificate
/// in a path contain an acceptable policy identifier.
/// </summary>
public sealed class X509ApplicationPolicyConstraintsExtension : X509Extension {
    const Byte REQUIRE_EXPLICIT_POLICY_TAG = 0x80;
    const Byte INHIBIT_POLICY_MAPPING_TAG = 0x81;
    static readonly Oid _oid = new(X509ExtensionOid.ApplicationPolicyConstraints);

    /// <summary>
    /// Initializes a new instance of the <strong>X509ApplicationPolicyConstraintsExtension</strong> class from
    /// an <see cref="AsnEncodedData"/> object and a value that identifies whether the extension is critical.
    /// </summary>
    /// <param name="constraints">The encoded data to use to create the extension.</param>
    /// <param name="critical"><strong>True</strong> if the extension is critical; otherwise, <strong>False</strong>.</param>
    /// <exception cref="ArgumentNullException"><strong>constraints</strong> parameter is null.</exception>
    /// <exception cref="Asn1InvalidTagException">The data in the <strong>constraints</strong> parameter is not valid extension value.</exception>
    /// <exception cref="ArgumentException">The encoded data is empty.</exception>
    public X509ApplicationPolicyConstraintsExtension(AsnEncodedData constraints, Boolean critical)
        : this(getRawData(constraints), critical) { }
    /// <summary>
    /// Initializes a new instance of the <strong>X509ApplicationPolicyConstraintsExtension</strong> class from
    /// ASN.1-encoded extension value and a value that identifies whether the extension is critical.
    /// </summary>
    /// <param name="constraints">ASN.1-encoded extension value. A <see cref="Byte"/> array converts implicitly.</param>
    /// <param name="critical"><strong>True</strong> if the extension is critical; otherwise, <strong>False</strong>.</param>
    /// <exception cref="ArgumentException"><strong>constraints</strong> is empty (or a null array).</exception>
    /// <exception cref="Asn1InvalidTagException">The data in the <strong>constraints</strong> parameter is not valid extension value.</exception>
    public X509ApplicationPolicyConstraintsExtension(ReadOnlyMemory<Byte> constraints, Boolean critical)
        : base(_oid, copyNonEmpty(constraints), critical) {
        m_decode(constraints);
    }
    /// <summary>
    /// Initializes a new instance of the <strong>X509ApplicationPolicyConstraintsExtension</strong> class from
    /// an <see cref="AsnEncodedData"/> object. The extension is always marked as critical.
    /// </summary>
    /// <param name="constraints">The encoded data to use to create the extension.</param>
    /// <exception cref="ArgumentNullException"><strong>constraints</strong> parameter is null.</exception>
    /// <exception cref="Asn1InvalidTagException">The data in the <strong>constraints</strong> parameter is not valid extension value.</exception>
    [Obsolete("Use the overload that takes 'critical' parameter. This overload always sets the extension critical.")]
    public X509ApplicationPolicyConstraintsExtension(AsnEncodedData constraints) : this(constraints, true) { }
    /// <summary>
    /// Initializes a new instance of the <strong>X509ApplicationPolicyConstraintsExtension</strong> class from
    /// a minimum and maximum number of certificates with required application policy.
    /// </summary>
    /// <param name="explicitPolicy">
    /// The number of additional certificates that may appear in the path before an explicit policy
    /// is required for the entire path
    /// </param>
    /// <param name="inhibitPolicy">
    /// the number of additional certificates that may appear in the path before policy mapping is no
    /// longer permitted.
    /// </param>
    /// <exception cref="ArgumentException">
    /// Both, <strong>explicitPolicy</strong> and <strong>inhibitPolicy</strong> parameters cannot be NULL.
    /// </exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// <strong>explicitPolicy</strong> or <strong>inhibitPolicy</strong> is negative.
    /// </exception>
    public X509ApplicationPolicyConstraintsExtension(Int32? explicitPolicy, Int32? inhibitPolicy) {
        if (explicitPolicy == null && inhibitPolicy == null) {
            throw new ArgumentException("All parameters 'explicitPolicy' and 'inhibitPolicy' cannot be NULL.");
        }
        if (explicitPolicy < 0) {
            throw new ArgumentOutOfRangeException(nameof(explicitPolicy), explicitPolicy, "Value cannot be negative.");
        }
        if (inhibitPolicy < 0) {
            throw new ArgumentOutOfRangeException(nameof(inhibitPolicy), inhibitPolicy, "Value cannot be negative.");
        }
        m_initialize(explicitPolicy, inhibitPolicy);
    }

    /// <summary>
    /// Gets the number of additional certificates that may appear in the path before an explicit policy
    /// is required for the entire path. When an explicit policy is required, it is necessary for all
    /// certificates in the path to contain an acceptable policy identifier in the certificate policies
    /// extension.  An acceptable policy identifier is the identifier of a policy required by the user
    /// of the certification path or the identifier of a policy that has been declared equivalent through
    /// policy mapping.
    /// </summary>
    public Int32? RequireExplicitPolicy { get; private set; }
    /// <summary>
    /// Gets the number of additional certificates that may appear in the path before policy mapping is no
    /// longer permitted. For example, a value of one indicates that policy mapping may be processed in
    /// certificates issued by the subject of this certificate, but not in additional certificates in the path.
    /// </summary>
    public Int32? InhibitPolicyMapping { get; private set; }

    // null check must happen before the base constructor dereferences the argument
    static Byte[] getRawData(AsnEncodedData constraints) {
        if (constraints == null) {
            throw new ArgumentNullException(nameof(constraints));
        }

        return constraints.RawData;
    }

    static Byte[] copyNonEmpty(ReadOnlyMemory<Byte> constraints) {
        if (constraints.IsEmpty) {
            throw new ArgumentException("Value cannot be empty.", nameof(constraints));
        }

        return constraints.ToArray();
    }

    void m_initialize(Int32? explicitPolicy, Int32? inhibitPolicy) {
        Oid = _oid;
        Critical = true;
        var builder = Asn1Builder.Create();
        if (explicitPolicy != null) {
            builder.AddImplicit(0, encodeSkipCerts(explicitPolicy.Value), false);
            RequireExplicitPolicy = explicitPolicy;
        }
        if (inhibitPolicy != null) {
            builder.AddImplicit(1, encodeSkipCerts(inhibitPolicy.Value), false);
            InhibitPolicyMapping = inhibitPolicy;
        }
        RawData = builder.GetEncoded();
    }
    // SkipCerts is INTEGER; AddImplicit replaces the tag of the encoded INTEGER with the context-specific one.
    static ReadOnlySpan<Byte> encodeSkipCerts(Int32 value) {
        return new Asn1Integer(value).GetRawDataAsMemory().Span;
    }
    // PolicyConstraints ::= SEQUENCE {
    //     requireExplicitPolicy [0] SkipCerts OPTIONAL,
    //     inhibitPolicyMapping  [1] SkipCerts OPTIONAL }
    // RFC 5280 requires at least one field to be present, so an empty sequence is rejected.
    void m_decode(ReadOnlyMemory<Byte> rawData) {
        var asn = new Asn1Reader(rawData);
        if (asn.Tag != 0x30 || asn.TagLength != rawData.Length || !asn.MoveNext()) {
            throw new Asn1InvalidTagException(asn.Offset);
        }
        Int32? requireExplicitPolicy = null;
        Int32? inhibitPolicyMapping = null;
        Boolean hasNext = true;
        if (asn.Tag == REQUIRE_EXPLICIT_POLICY_TAG) {
            requireExplicitPolicy = readSkipCerts(asn);
            hasNext = asn.MoveNextSibling();
        }
        if (hasNext) {
            if (asn.Tag != INHIBIT_POLICY_MAPPING_TAG) {
                throw new Asn1InvalidTagException(asn.Offset);
            }
            inhibitPolicyMapping = readSkipCerts(asn);
            asn.ThrowIfHasNextSibling();
        }
        RequireExplicitPolicy = requireExplicitPolicy;
        InhibitPolicyMapping = inhibitPolicyMapping;
    }
    static Int32 readSkipCerts(Asn1Reader asn) {
        ReadOnlyMemory<Byte> content = asn.GetPayloadAsMemory();
        if (content.IsEmpty) {
            throw new Asn1InvalidTagException(asn.Offset);
        }
        Byte[] bigEndian = content.ToArray();
        Array.Reverse(bigEndian);
        BigInteger value = new(bigEndian);
        if (value < Int32.MinValue || value > Int32.MaxValue) {
            throw new Asn1InvalidTagException(asn.Offset);
        }

        return (Int32)value;
    }
}