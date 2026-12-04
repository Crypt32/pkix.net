using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;

namespace SysadminsLV.PKI.Cryptography.X509Certificates;

/// <summary>
/// Represents a certificate policy qualifier as specified in the <see href="http://tools.ietf.org/html/rfc5280">RFC 5280</see>.
/// <para>Certificate policy qualifier may be either a URL to an online policy repository or textual policy information.
/// Qualifiers of other types are preserved as is.</para>
/// </summary>
/// <remarks>
/// The object is immutable. <see cref="Encode"/> returns the encoding the object was created with, which
/// for a decoded object is the original data.
/// </remarks>
public class X509PolicyQualifier {
    const Int32 MAX_DISPLAY_TEXT_LENGTH = 200;
    // DisplayText ::= CHOICE { ia5String, visibleString, bmpString, utf8String }
    static readonly Asn1Type[] _displayTextTypes = [Asn1Type.IA5String, Asn1Type.VisibleString, Asn1Type.BMPString, Asn1Type.UTF8String];
    readonly Byte[] _rawData;
    readonly String _qualifierId;
    readonly Int32[] _noticeNumbers = [];
    readonly Uri? _policyUrl;

    /// <summary>
    /// Initializes a new instance of the <see cref="X509PolicyQualifier"/> class from a string that contains a URL
    /// to an online certificate policy repository.
    /// </summary>
    /// <param name="url">A string that contains URL information. It is encoded as is and must contain only ASCII characters.</param>
    /// <exception cref="ArgumentNullException"><strong>url</strong> parameter is null.</exception>
    /// <exception cref="ArgumentException"><strong>url</strong> is empty or contains non-ASCII characters.</exception>
    public X509PolicyQualifier(String url) {
        if (url == null) {
            throw new ArgumentNullException(nameof(url));
        }
        if (url.Length == 0) {
            throw new ArgumentException("Value cannot be empty.", nameof(url));
        }
        // CPSuri ::= IA5String
        if (url.Any(x => x > 0x7F)) {
            throw new ArgumentException("URL must contain only ASCII characters.", nameof(url));
        }
        Type = X509PolicyQualifierType.CpsUrl;
        _qualifierId = X509ExtensionOid.PolicyQualifierCps;
        PolicyUrlString = url;
        _policyUrl = Uri.TryCreate(url, UriKind.Absolute, out Uri uri) ? uri : null;
        _rawData = Asn1Builder.Create()
            .AddObjectIdentifier(new Oid(_qualifierId))
            .AddIA5String(url)
            .GetEncoded();
    }
    /// <summary>
    /// Initializes a new instance of the <see cref="X509PolicyQualifier"/> class from either or both notice reference
    /// and explicit notice text. If a notice reference is specified, the notice number list is <c>[1]</c>.
    /// </summary>
    /// <param name="noticeText">A string that contains brief policy information.</param>
    /// <param name="noticeRef">A string that contains brief information about organization name.</param>
    /// <exception cref="ArgumentException">
    /// Both, <strong>noticeText</strong> and <strong>noticeRef</strong> are null or empty, or any of them is longer than 200 characters.
    /// </exception>
    public X509PolicyQualifier(String? noticeText, String? noticeRef) : this(noticeText, noticeRef, null) { }
    /// <summary>
    /// Initializes a new instance of the <see cref="X509PolicyQualifier"/> class from either or both notice reference
    /// and explicit notice text.
    /// </summary>
    /// <param name="noticeText">A string that contains brief policy information.</param>
    /// <param name="noticeRef">A string that contains brief information about organization name.</param>
    /// <param name="noticeNumbers">
    /// Notice numbers that identify the notices in the organization. Can be used only with <strong>noticeRef</strong>.
    /// If null, a single number <c>1</c> is used for a notice reference. An empty list is encoded as an empty sequence.
    /// </param>
    /// <exception cref="ArgumentException">
    /// Both, <strong>noticeText</strong> and <strong>noticeRef</strong> are null or empty; any of them is longer than
    /// 200 characters; or <strong>noticeNumbers</strong> is specified without <strong>noticeRef</strong>.
    /// </exception>
    public X509PolicyQualifier(String? noticeText, String? noticeRef, IEnumerable<Int32>? noticeNumbers) {
        Boolean hasText = !String.IsNullOrEmpty(noticeText);
        Boolean hasRef = !String.IsNullOrEmpty(noticeRef);
        if (!hasText && !hasRef) {
            throw new ArgumentException("Both 'noticeText' and 'noticeRef' parameters cannot be null or empty.", nameof(noticeText));
        }
        if (hasText && charCount(noticeText!) > MAX_DISPLAY_TEXT_LENGTH) {
            throw new ArgumentException("Notice text cannot be larger than 200 characters.", nameof(noticeText));
        }
        if (hasRef && charCount(noticeRef!) > MAX_DISPLAY_TEXT_LENGTH) {
            throw new ArgumentException("Notice reference cannot be larger than 200 characters.", nameof(noticeRef));
        }
        if (!hasRef && noticeNumbers is not null) {
            throw new ArgumentException("Notice numbers require a notice reference.", nameof(noticeNumbers));
        }
        Type = X509PolicyQualifierType.UserNotice;
        _qualifierId = X509ExtensionOid.PolicyQualifierUserNotice;
        if (hasRef) {
            NoticeReference = noticeRef;
            _noticeNumbers = noticeNumbers?.ToArray() ?? [1];
        }
        if (hasText) {
            NoticeText = noticeText;
        }
        // UserNotice ::= SEQUENCE { noticeRef NoticeReference OPTIONAL, explicitText DisplayText OPTIONAL }
        var notice = Asn1Builder.Create();
        if (hasRef) {
            notice.AddSequence(x => x
                .AddUTF8String(noticeRef!)
                .AddSequence(n => {
                    foreach (Int32 number in _noticeNumbers) {
                        n.AddInteger(number);
                    }

                    return n;
                }));
        }
        if (hasText) {
            notice.AddUTF8String(noticeText!);
        }
        _rawData = Asn1Builder.Create()
            .AddObjectIdentifier(new Oid(_qualifierId))
            .AddDerData(notice.GetEncoded())
            .GetEncoded();
    }
    /// <summary>
    /// Initializes a new instance of the <see cref="X509PolicyQualifier"/> class from ASN.1-encoded <strong>PolicyQualifierInfo</strong>.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded memory block. A <see cref="Byte"/> array converts implicitly.</param>
    /// <exception cref="ArgumentException"><strong>rawData</strong> is empty (or a null array).</exception>
    /// <exception cref="Asn1InvalidTagException">The data is not a valid <strong>PolicyQualifierInfo</strong> structure.</exception>
    /// <remarks>
    /// Decoding is lenient about values: text length is not checked and any of the string types allowed by
    /// RFC 5280 is accepted. A qualifier of unknown type is kept as is and has <see cref="Type"/> set to
    /// <see cref="X509PolicyQualifierType.Unknown"/>.
    /// </remarks>
    public X509PolicyQualifier(ReadOnlyMemory<Byte> rawData) {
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
            _qualifierId = new Asn1ObjectIdentifier(asn).Value.Value!;
            // qualifier ANY is not optional, its type depends on the qualifier identifier
            switch (_qualifierId) {
                case X509ExtensionOid.PolicyQualifierCps:
                    Type = X509PolicyQualifierType.CpsUrl;
                    asn.MoveNextSiblingAndExpectTags(_displayTextTypes);
                    PolicyUrlString = readDisplayText(asn);
                    _policyUrl = Uri.TryCreate(PolicyUrlString, UriKind.Absolute, out Uri uri) ? uri : null;
                    break;
                case X509ExtensionOid.PolicyQualifierUserNotice:
                    Type = X509PolicyQualifierType.UserNotice;
                    asn.MoveNextSiblingAndExpectTags(0x30);
                    _noticeNumbers = decodeUserNotice(asn.GetReader());
                    break;
                default:
                    Type = X509PolicyQualifierType.Unknown;
                    if (!asn.MoveNextSibling()) {
                        throw new Asn1InvalidTagException(asn.Offset);
                    }
                    break;
            }
            asn.ThrowIfHasNextSibling();
        } catch (Exception ex) when (ex is not Asn1InvalidTagException) {
            throw new Asn1InvalidTagException(0);
        }
        _rawData = rawData.ToArray();
    }

    /// <summary>
    /// Gets policy qualifier type.
    /// </summary>
    public X509PolicyQualifierType Type { get; }
    /// <summary>
    /// Gets policy qualifier object identifier.
    /// </summary>
    public Oid QualifierId => new(_qualifierId);
    /// <summary>
    /// Gets a URL to an online policy repository. The value is null if the string is not a well-formed absolute URI.
    /// </summary>
    [Obsolete("Use PolicyUrlString property. This property is null when the value is not a well-formed absolute URI and will be removed in a future version.")]
    public Uri? PolicyUrl => _policyUrl;
    /// <summary>
    /// Gets a raw value of CPS Pointer as a string.
    /// </summary>
    public String? PolicyUrlString { get; }
    /// <summary>
    /// Gets an organization name associated with a qualifier.
    /// </summary>
    public String? NoticeReference { get; private set; }
    /// <summary>
    /// Gets an explicit notice text which is displayed in the certificate view UI.
    /// </summary>
    public String? NoticeText { get; private set; }
    /// <summary>
    /// Gets the first notice number, or 0 if there are no notice numbers. See <see cref="NoticeNumbers"/>.
    /// </summary>
    public Int32 NoticeNumber => _noticeNumbers.Length > 0 ? _noticeNumbers[0] : 0;
    /// <summary>
    /// Gets notice numbers that identify the notices of the organization in <see cref="NoticeReference"/>.
    /// </summary>
    public IReadOnlyList<Int32> NoticeNumbers => _noticeNumbers.ToArray();

    // counts characters, a surrogate pair is one character
    static Int32 charCount(String value) {
        Int32 count = 0;
        foreach (Char c in value) {
            if (!Char.IsLowSurrogate(c)) {
                count++;
            }
        }

        return count;
    }
    // reads the string at the current position of the reader: any of the allowed types derives from Asn1String
    static String readDisplayText(Asn1Reader asn) {
        if (!_displayTextTypes.Contains((Asn1Type)asn.Tag)) {
            throw new Asn1InvalidTagException(asn.Offset);
        }

        return ((Asn1String)asn.GetTagObject()).Value;
    }
    // the reader is positioned at the UserNotice element (GetReader slices the tree without copying)
    Int32[] decodeUserNotice(Asn1Reader asn) {
        Int32[] numbers = [];
        // both fields are optional, empty sequence is valid
        Boolean hasNext = asn.MoveNext();
        if (hasNext && asn.Tag == 0x30) {
            numbers = decodeNoticeReference(asn.GetReader());
            hasNext = asn.MoveNextSibling();
        }
        if (hasNext) {
            NoticeText = readDisplayText(asn);
            asn.ThrowIfHasNextSibling();
        }

        return numbers;
    }
    // the reader is positioned at the NoticeReference element
    Int32[] decodeNoticeReference(Asn1Reader asn) {
        // NoticeReference ::= SEQUENCE { organization DisplayText, noticeNumbers SEQUENCE OF INTEGER }
        asn.MoveNextAndExpectTags(_displayTextTypes);
        NoticeReference = readDisplayText(asn);
        asn.MoveNextSiblingAndExpectTags(0x30);
        var numbers = new List<Int32>();
        Asn1Reader numberReader = asn.GetReader();
        if (numberReader.MoveNext()) {
            do {
                if (numberReader.Tag != (Byte)Asn1Type.INTEGER || numberReader.PayloadLength == 0) {
                    throw new Asn1InvalidTagException(numberReader.Offset);
                }
                // values that do not fit Int32 fail with OverflowException, which is reported as invalid data
                numbers.Add((Int32)new Asn1Integer(numberReader).Value);
            } while (numberReader.MoveNextSibling());
        }
        asn.ThrowIfHasNextSibling();

        return numbers.ToArray();
    }

    /// <summary>
    /// Encodes current object to a ASN.1-encoded byte array.
    /// </summary>
    /// <returns>ASN.1-encoded byte array.</returns>
    /// <remarks>
    /// The returned data is the encoding the object was created with. When the object is created from text,
    /// the URL is encoded as <strong>IA5String</strong>, the notice reference and explicit text are encoded as
    /// <strong>UTF8String</strong>.
    /// </remarks>
    public Byte[] Encode() {
        return _rawData.ToArray();
    }
}