#nullable enable
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;

namespace SysadminsLV.PKI.Cryptography;

/// <summary>
/// Specifies an algorithm used to encrypt or sign data. This class includes the object identifier
/// (<strong>OID</strong>) of the algorithm and any needed parameters for that algorithm. 
/// </summary>
/// <remarks>This class supports PKCS#2.1 signature format.</remarks>
public class AlgorithmIdentifier {
    readonly List<Byte> _rawData = [];
    Oid algId;
    Byte[]? param;

    /// <summary>
    /// Initializes a new instance of the <strong>AlgorithmIdentifier</strong> class from a ASN.1-encoded
    /// data that represents an <strong>AlgorithmIdentifier</strong> structure.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded memory block. A <see cref="Byte"/> array converts implicitly.</param>
    /// <exception cref="ArgumentException"><strong>rawData</strong> is empty (or a null array).</exception>
    /// <exception cref="Asn1InvalidTagException">Data is not a valid <strong>AlgorithmIdentifier</strong> structure.</exception>
    public AlgorithmIdentifier(ReadOnlyMemory<Byte> rawData) {
        if (rawData.IsEmpty) {
            throw new ArgumentException("Value cannot be empty.", nameof(rawData));
        }
        decode(rawData);
    }
    ///// <summary>
    ///// Initializes a new instance of the <strong>AlgorithmIdentifier</strong> class from an algorithm
    ///// object identifier without parameters.
    ///// </summary>
    ///// <param name="oid">Algorithm object identifier.</param>
    //public AlgorithmIdentifier(Oid oid) : this(oid, null) { }
    ///  <summary>
    ///  Initializes a new instance of the <strong>AlgorithmIdentifier</strong> class from an algorithm
    ///  object identifier and, optionally, algorithm parameters.
    ///  </summary>
    ///  <param name="oid">Algorithm object identifier.</param>
    ///  <param name="parameters">
    /// 		A ASN.1-encoded byte array that represents algorithm parameters.
    ///  
    /// 		This parameter can be <strong>NULL</strong> or empty, which means the structure has no parameters.
    ///  </param>
    ///  <exception cref="ArgumentNullException">
    ///     <strong>oid</strong> parameter is null.
    /// </exception>
    ///  <exception cref="ArgumentException">
    ///     <strong>parameters</strong> is not exactly one complete ASN.1-encoded element.
    /// </exception>
    /// <remarks>
    ///     When <strong>parameters</strong> is <strong>null</strong> or empty, the parameters field is omitted from the encoded structure.
    ///     Some algorithms (such as RSA-based signatures) require explicit ASN.1 <strong>NULL</strong> parameters. In that case pass
    ///     the encoded <strong>NULL</strong> explicitly: <c>[5, 0]</c>.
    ///     <para>
    ///     The parameters field is ASN.1 <c>ANY</c>, so any tag is accepted. Only the structure is checked: <strong>parameters</strong>
    ///     must be exactly one complete, well-formed ASN.1 element, including its nested elements.
    ///     </para>
    /// </remarks>
    public AlgorithmIdentifier(Oid oid, Byte[]? parameters) {
        if (oid == null) {
            throw new ArgumentNullException(nameof(oid));
        }
        encode(oid, parameters);
        algId = oid;
    }

    /// <summary>
    /// Gets an object identifier of an algorithm.
    /// </summary>
    public Oid AlgorithmId => new(algId.Value, algId.FriendlyName);
    /// <summary>
    /// Gets a byte array that provides encoded algorithm-specific parameters. In many cases, there are no
    /// parameters.
    /// </summary>
    public Byte[]? Parameters => param?.ToArray();
    /// <summary>
    /// Gets algorithm identifier ASN.1-encoded byte array.
    /// </summary>
    public Byte[] RawData => _rawData.ToArray();

    void decode(ReadOnlyMemory<Byte> rawData) {
        var asn = new Asn1Reader(rawData);
        if (asn.Tag != 48) {
            throw new Asn1InvalidTagException(asn.Offset);
        }
        asn.MoveNextAndExpectTags(Asn1Type.OBJECT_IDENTIFIER);
        algId = new Asn1ObjectIdentifier(asn).Value;
        if (asn.MoveNextSibling()) {
            param = asn.GetTagRawDataAsMemory().ToArray();
            // AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL }
            asn.ThrowIfHasNextSibling();
        }
        _rawData.AddRange(rawData.ToArray());
    }
    void encode(Oid oid, Byte[]? parameters) {
        // null or empty means no parameters. ASN.1 NULL must be passed explicitly (5, 0).
        if (parameters is { Length: > 0 }) {
            validateParameters(parameters);
            param = parameters.ToArray();
        } else {
            param = null;
        }
        var builder = Asn1Builder.Create().AddObjectIdentifier(oid);
        if (param is not null) {
            builder.AddDerData(param);
        }
        
        _rawData.AddRange(builder.GetEncoded());
    }

    // parameters must be exactly one complete ASN.1 element, otherwise the structure we write is corrupted.
    static void validateParameters(Byte[] parameters) {
        Boolean valid;
        try {
            var asn = new Asn1Reader(parameters);
            valid = asn.TagLength == parameters.Length;
            // the reader checks only the outer header on creation, walk nested elements to catch overruns
            while (valid && asn.MoveNext()) { }
        } catch (Exception ex) {
            throw new ArgumentException("Parameters are not a valid ASN.1-encoded element.", nameof(parameters), ex);
        }
        if (!valid) {
            throw new ArgumentException("Parameters must be a single complete ASN.1-encoded element.", nameof(parameters));
        }
    }

    /// <summary>
    /// Formats a current object to string.
    /// </summary>
    /// <returns>Formatted string.</returns>
    public override String ToString() {
        var sb = new StringBuilder();
        var algParamString = new StringBuilder();
        if (param == null) {
            // no parameters
        } else if (param.Length == 2 && param[0] == 5 && param[1] == 0) {
            algParamString.Append(" NULL");
        } else {
            algParamString.Append(Environment.NewLine + "    ");
            EncodingType format = EncodingType.Hex;
            if (param.Length > 16) {
                format = EncodingType.HexAddress;
            }
            algParamString.Append(
                AsnFormatter.BinaryToString(param, format)
                    .Replace(Environment.NewLine, Environment.NewLine + "    ")
                    .TrimEnd());
        }
        sb.Append(
            // TODO: algorithm identifier is more than signature algorithm identifier, it is commonly used
            // TODO: structure type in X.509 and PKCS world
            $"""
             Signature Algorithm:
                 Algorithm ObjectId: {AlgorithmId.Format(true)}
                 Algorithm Parameters:{algParamString}

             """);
        return sb.ToString();
    }
}