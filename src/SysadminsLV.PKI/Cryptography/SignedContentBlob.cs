#nullable enable
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;

namespace SysadminsLV.PKI.Cryptography;

/// <summary>
/// This class represents an encoded content to be signed and a BLOB to hold the signature.
/// The <see cref="ToBeSignedData"/> member is an encoded X.509 certificate, certificate revocation list
/// (<strong>CRL</strong>), certificate trust list (<strong>CTL</strong>) or certificate request.
/// </summary>
public class SignedContentBlob {
    ///  <summary>
    ///  Initializes a new instance of the <strong>SignedContentBlob</strong> class from ASN.1-encoded data. A <see cref="Byte"/> array converts implicitly.
    ///  </summary>
    ///  <param name="rawData">
    /// 		ASN.1-encoded object that represents a <strong>SignedContentInfo</strong> structure.
    ///  </param>
    /// <param name="type">
    ///     Specifies the content type in the <strong>rawData</strong> parameter.
    /// </param>
    /// <exception cref="ArgumentException"><strong>rawData</strong> is empty (or a null array).</exception>
    /// <exception cref="ArgumentOutOfRangeException"><strong>type</strong> is not a valid blob type.</exception>
    public SignedContentBlob(ReadOnlyMemory<Byte> rawData, ContentBlobType type) {
        if (rawData.IsEmpty) {
            throw new ArgumentException("Value cannot be empty.", nameof(rawData));
        }

        BlobType = type;
        switch (type) {
            case ContentBlobType.SignedBlob:
                m_decode(rawData);
                break;
            case ContentBlobType.ToBeSignedBlob:
                ToBeSignedData = rawData.ToArray();
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(type), type, null);
        }
    }

    /// <summary>
    /// Gets the current blob type.
    /// </summary>
    public ContentBlobType BlobType { get; private set; }
    /// <summary>
    /// A BLOB that has been encoded by using Distinguished Encoding Rules (DER) and that is to be signed.
    /// </summary>
    public Byte[] ToBeSignedData { get; private set; }
    /// <summary>
    /// An <see cref="AlgorithmIdentifier"/> object that contains the signature algorithm type and
    /// any associated additional parameters.
    /// </summary>
    public AlgorithmIdentifier SignatureAlgorithm { get; private set; }
    /// <summary>
    /// BLOB containing a signed hash of the encoded data.
    /// </summary>
    public Asn1BitString Signature { get; set; }

    /// <summary>
    /// Gets raw signature value without outer ASN.1 container.
    /// </summary>
    /// <returns>Raw signature.</returns>
    public Byte[] GetRawSignature() {
        if (isRsSignature(SignatureAlgorithm.AlgorithmId)) {
            var asn = new Asn1Reader(Signature.Value);

            asn.MoveNextAndExpectTags(Asn1Type.INTEGER);
            var r = asn.GetPayload().ToList();
            if (r[0] == 0) { r.RemoveAt(0); }

            asn.MoveNextSiblingAndExpectTags(Asn1Type.INTEGER);
            var s = asn.GetPayload().ToList();
            if (s[0] == 0) { s.RemoveAt(0); }
            // signature is exactly SEQUENCE { r INTEGER, s INTEGER }
            asn.ThrowIfHasNextSibling();

            var signature = new List<Byte>(r);
            signature.AddRange(s);
            return signature.ToArray();
        }

        return Signature.Value;
    }

    // true if the signature value is SEQUENCE { INTEGER r, INTEGER s }: classic ECDSA and DSA only.
    // ML-DSA, SLH-DSA and composite names contain "DSA" too, but their signatures are opaque byte strings.
    static Boolean isRsSignature(Oid signatureAlgorithm) {
        String oid = signatureAlgorithm.Value ?? String.Empty;
        if (SignatureSchemeRegistry.IsPure(oid) || SignatureSchemeRegistry.FindComposite(oid) is not null) {
            return false;
        }
        if (SignatureSchemeRegistry.FindClassic(oid) is { } entry) {
            return entry.KeyAlgorithm is AlgorithmOid.ECC or AlgorithmOid.DSA;
        }

        // other classic identifiers (for example, DSA with SHA-2 or ECDSA with specified parameters)
        return (signatureAlgorithm.FriendlyName ?? String.Empty).ToUpperInvariant().Contains("DSA");
    }

    void m_decode(ReadOnlyMemory<Byte> rawData) {
        var asn = new Asn1Reader(rawData);
        if (asn.Tag != 48) {
            throw new Asn1InvalidTagException(asn.Offset);
        }
        asn.MoveNextAndExpectTags(0x30);
        ToBeSignedData = asn.GetTagRawData();
        asn.MoveNextSiblingAndExpectTags(0x30);
        SignatureAlgorithm = new AlgorithmIdentifier(asn.GetTagRawDataAsMemory());
        asn.MoveNextSiblingAndExpectTags(Asn1Type.BIT_STRING);
        Signature = new Asn1BitString(asn);
        // signedContent ::= SEQUENCE { tbs, signatureAlgorithm, signature }, nothing else
        asn.ThrowIfHasNextSibling();
    }

    /// <summary>
    /// Signs <see cref="ToBeSignedData"/> data by using client-provided message signer.
    /// </summary>
    /// <param name="signerInfo">Configured message signer object which is used to sign the data.</param>
    public void Sign(ICryptSigner signerInfo) {
        Byte[] rawSignature = signerInfo.SignData(ToBeSignedData);
        // the wire format of the signature depends on the key algorithm.
        Byte[] encodedSignature = signerInfo is CryptSigner cryptSigner
            ? cryptSigner.EncodeSignature(rawSignature)
            : AsymmetricKeyPair.EncodeSignature(signerInfo.PublicKeyAlgorithm, rawSignature);
        // Asn1BitString writes the 'unused bits' octet by itself
        Signature = new Asn1BitString(encodedSignature, 0);
        SignatureAlgorithm = signerInfo.GetAlgorithmIdentifier();
        BlobType = ContentBlobType.SignedBlob;
    }
    /// <summary>
    /// Hashes current blob in <see cref="ToBeSignedData"/> member, constructs algorithm identifier
    /// (usually, with "NoSign" suffix) and attaches hash value in the signature section.
    /// </summary>
    /// <param name="hashAlgorithm">Hash algorithm to use for hashing.</param>
    /// <exception cref="ArgumentException">
    /// Hash algorithm is not valid or cannot be mapped to respective signature algorithm.
    /// </exception>
    /// <exception cref="ArgumentNullException">
    /// <strong>hashAlgorithm</strong> parameter is null.
    /// </exception>
    public void Hash(Oid hashAlgorithm) {
        if (hashAlgorithm == null) {
            throw new ArgumentNullException(nameof(hashAlgorithm));
        }
        Oid.FromOidValue(hashAlgorithm.Value, OidGroup.HashAlgorithm);
        Oid transformedOid = hashAlgorithm.MapHashToSignatureOid();
        using var hasher = HashAlgorithm.Create(hashAlgorithm.FriendlyName);
        if (hasher == null) {
            throw new ArgumentException("Specified hash algorithm is not valid hashing algorithm");
        }
        Signature = new Asn1BitString(hasher.ComputeHash(ToBeSignedData), 0);
        SignatureAlgorithm = new AlgorithmIdentifier(transformedOid, new Asn1Null().GetRawData());
        BlobType = ContentBlobType.SignedBlob;
    }
    /// <summary>
    /// Encodes current object to ASN-encoded signed blob object.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// The TBS blob is not signed.
    /// </exception>
    /// <returns>ASN-encoded signed blob.</returns>
    public Byte[] Encode() {
        if (BlobType == ContentBlobType.ToBeSignedBlob) {
            throw new InvalidOperationException("The object is not signed");
        }

        return Asn1Builder.Create(ToBeSignedData)
            .AddDerData(SignatureAlgorithm.RawData)
            .AddDerData(Signature.GetRawData())
            .GetEncoded();
    }
}