using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SysadminsLV.Asn1Parser;

namespace SysadminsLV.PKI.Cryptography.X509Certificates;

/// <summary>
/// Represents application policy mappings certificate extension.
/// </summary>
/// <remarks>
/// The special anyApplicationPolicy value (1.3.6.1.4.1.311.10.12.1) cannot be mapped to or from, so creating an extension from
/// <see cref="OidMapping"/> objects rejects it. Decoding an existing extension does not validate mapped OIDs.
/// </remarks>
public sealed class X509ApplicationPolicyMappingsExtension : X509Extension {
    const String AnyPolicyOid = "1.3.6.1.4.1.311.10.12.1";
    static readonly Oid _oid = new(X509ExtensionOid.ApplicationPolicyMappings);
    readonly OidMappingCollection _mappings = new();

    /// <summary>
    /// Initializes a new instance of the <strong>X509ApplicationPolicyMappingsExtension</strong> class from
    /// an <see cref="AsnEncodedData"/> object and a value that identifies whether the extension is critical.
    /// </summary>
    /// <param name="mappings">The encoded data to use to create the extension.</param>
    /// <param name="critical"><strong>True</strong> if the extension is critical; otherwise, <strong>False</strong>.</param>
    /// <exception cref="ArgumentNullException"><strong>mappings</strong> parameter is null.</exception>
    /// <exception cref="ArgumentException">The encoded data is empty.</exception>
    /// <exception cref="Asn1InvalidTagException">
    /// The data in the <strong>mappings</strong> parameter is not valid extension value.
    /// </exception>
    public X509ApplicationPolicyMappingsExtension(AsnEncodedData mappings, Boolean critical)
        : this(getRawData(mappings), critical) { }
    /// <summary>
    /// Initializes a new instance of the <strong>X509ApplicationPolicyMappingsExtension</strong> class from
    /// ASN.1-encoded extension value and a value that identifies whether the extension is critical.
    /// </summary>
    /// <param name="mappings">ASN.1-encoded extension value. A <see cref="Byte"/> array converts implicitly.</param>
    /// <param name="critical"><strong>True</strong> if the extension is critical; otherwise, <strong>False</strong>.</param>
    /// <exception cref="ArgumentException"><strong>mappings</strong> is empty (or a null array).</exception>
    /// <exception cref="Asn1InvalidTagException">
    /// The data in the <strong>mappings</strong> parameter is not valid extension value.
    /// </exception>
    public X509ApplicationPolicyMappingsExtension(ReadOnlyMemory<Byte> mappings, Boolean critical)
        : base(_oid, copyNonEmpty(mappings), critical) {
        // decoding is lenient: an existing extension is parsed as is, only creating a new one is restricted
        _mappings.Decode(mappings);
    }
    /// <summary>
    /// Initializes a new instance of the <strong>X509ApplicationPolicyMappingsExtension</strong> class from
    /// an <see cref="AsnEncodedData"/> object. The extension is always marked as critical.
    /// </summary>
    /// <param name="mappings">The encoded data to use to create the extension.</param>
    /// <exception cref="ArgumentNullException"><strong>mappings</strong> parameter is null.</exception>
    /// <exception cref="Asn1InvalidTagException">The data in the <strong>mappings</strong> parameter is not valid extension value.</exception>
    [Obsolete("Use the overload that takes 'critical' parameter. This overload always sets the extension critical.")]
    public X509ApplicationPolicyMappingsExtension(AsnEncodedData mappings) : this(mappings, true) { }
    /// <summary>
    /// Initializes a new instance of the <strong>X509ApplicationPolicyMappingsExtension</strong> class from
    /// a <see cref="OidMappingCollection"/> object. The extension is always marked as critical.
    /// </summary>
    /// <param name="mappings">A collection of <see cref="OidMapping"/> objects. The collection is copied.</param>
    /// <exception cref="ArgumentNullException"><strong>mappings</strong> parameter is null.</exception>
    /// <exception cref="ArgumentException">
    /// <strong>mappings</strong> is empty, contains a null element, or maps the special anyApplicationPolicy value to or from another OID.
    /// </exception>
    public X509ApplicationPolicyMappingsExtension(OidMappingCollection mappings) {
        if (mappings is null) {
            throw new ArgumentNullException(nameof(mappings));
        }
        if (mappings.Count == 0) {
            throw new ArgumentException("At least one OID mapping is required.", nameof(mappings));
        }
        foreach (OidMapping mapping in mappings) {
            if (mapping is null) {
                throw new ArgumentException("The collection contains a null element.", nameof(mappings));
            }
        }
        // copy: the caller's collection must not be able to change the extension later
        var list = new OidMappingCollection(mappings);
        if (list.ContainsOid(AnyPolicyOid)) {
            throw new ArgumentException("The special 'All Application Policies' policy cannot be mapped to or from.", nameof(mappings));
        }
        RawData = list.Encode();
        Oid = _oid;
        Critical = true;
        _mappings.AddRange(list);
    }
    /// <summary>
    /// Initializes a new instance of the <strong>X509ApplicationPolicyMappingsExtension</strong> class from
    /// an array of <see cref="OidMapping"/> objects. The extension is always marked as critical.
    /// </summary>
    /// <param name="mappings">An array of <see cref="OidMapping"/> objects.</param>
    /// <exception cref="ArgumentNullException"><strong>mappings</strong> parameter is null.</exception>
    /// <exception cref="ArgumentException">
    /// <strong>mappings</strong> is empty, contains a null element, or maps the special anyApplicationPolicy value to or from another OID.
    /// </exception>
    [Obsolete("Use the overload that takes OidMappingCollection.")]
    public X509ApplicationPolicyMappingsExtension(OidMapping[] mappings) : this(toCollection(mappings)) { }

    /// <summary>
    /// Gets a collection of policy mappings.
    /// </summary>
    public OidMappingCollection OidMappings => new(_mappings);

    static OidMappingCollection toCollection(OidMapping[] mappings) {
        if (mappings is null) {
            throw new ArgumentNullException(nameof(mappings));
        }

        return new OidMappingCollection(mappings);
    }
    // null check must happen before the base constructor dereferences the argument
    static Byte[] getRawData(AsnEncodedData mappings) {
        if (mappings == null) {
            throw new ArgumentNullException(nameof(mappings));
        }

        return mappings.RawData;
    }
    static Byte[] copyNonEmpty(ReadOnlyMemory<Byte> mappings) {
        if (mappings.IsEmpty) {
            throw new ArgumentException("Value cannot be empty.", nameof(mappings));
        }

        return mappings.ToArray();
    }
}