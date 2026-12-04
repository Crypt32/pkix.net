#nullable enable
using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SysadminsLV.Asn1Parser;

namespace SysadminsLV.PKI.Cryptography.X509Certificates;

/// <summary>
/// Represents the X.509 Application Policy Constraints certificate extension. The policy constraints
/// extension can be used in certificates issued to CAs.The policy constraints extension constrains
/// path validation in two ways.  It can be used to prohibit policy mapping or require that each certificate
/// in a path contain an acceptable policy identifier.
/// </summary>
public sealed class X509ApplicationPolicyConstraintsExtension : X509Extension {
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
        PolicyConstraintsCodec.Decode(constraints, out Int32? requireExplicitPolicy, out Int32? inhibitPolicyMapping);
        RequireExplicitPolicy = requireExplicitPolicy;
        InhibitPolicyMapping = inhibitPolicyMapping;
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
        RawData = PolicyConstraintsCodec.Encode(explicitPolicy, inhibitPolicy);
        Oid = _oid;
        Critical = true;
        RequireExplicitPolicy = explicitPolicy;
        InhibitPolicyMapping = inhibitPolicy;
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
}