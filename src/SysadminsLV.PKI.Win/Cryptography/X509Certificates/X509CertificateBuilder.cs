#nullable enable
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using PKI.Structs;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;
using SysadminsLV.PKI.Structs;
using SysadminsLV.PKI.Utils;
using SysadminsLV.PKI.Win32;

namespace SysadminsLV.PKI.Cryptography.X509Certificates;

/// <summary>
/// Represents a version 3 X.509 certificate generator class. This class is intended to generate in-memory
/// certificates without having to install them in certificate store.
/// </summary>
/// <remarks>
/// Although, the certificate is created in-memory, private key material still persists in CSP/KSP. When the
/// certificate is no longer necessary, call <see cref="X509Certificate2ExtensionsWin.DeletePrivateKey">
/// X509Certificate2.DeletePrivateKey</see> extension method.
/// </remarks>
public class X509CertificateBuilder {
    readonly Byte[] _versionBytes = [0xa0, 03, 02, 01, 02];
    readonly HashSet<String> _excludedExtensions = [
        X509ExtensionOid.SubjectKeyIdentifier,
        X509ExtensionOid.AuthorityKeyIdentifier
    ];
    readonly X509ExtensionCollection _extensions = [];

    X509ExtensionCollection finalExtensions = [];
    Byte[] serialNumber = [];

    /// <summary>
    /// Gets the version of X.509 certificate. This class creates only version 3 certificates.
    /// </summary>
    public Int32 Version => 3;
    /// <summary>
    /// Gets or sets a serial number. Input string must consist of hex characters only.
    /// </summary>
    public String? SerialNumber { get; set; }
    /// <summary>
    /// Gets or sets subject of the certificate. If this is self-signed certificate, subject will be copied to
    /// issuer field.
    /// </summary>
    public X500DistinguishedName? SubjectName { get; set; }
    /// <summary>
    /// Gets or sets the date in local time on which a certificate becomes valid. Default value is current
    /// date and time. If external signer is used, this value cannot be less than NotBefore value of the
    /// signer certificate.
    /// </summary>
    public DateTime NotBefore { get; set; } = DateTime.Now;
    /// <summary>
    /// Gets or sets the date in local time after which a certificate is no longer valid. This value cannot be
    /// earlier than <see cref="NotBefore"/> value. If external signer is used, this value cannot exceed NotAfter
    /// value of the signer certificate.
    /// </summary>
    public DateTime NotAfter { get; set; } = DateTime.Now.AddYears(1);
    /// <summary>
    /// Gets a collection of user-supplied extensions to include in certificate.
    /// </summary>
    /// <remarks>
    /// When adding extensions, <strong>Subject Key Identifier</strong> and <strong>Authority Key Identifier</strong>
    /// are generated at runtime and are ignored in this collection
    /// </remarks>
    public X509ExtensionCollection Extensions { get; } = [];
    /// <summary>
    /// Gets or sets hashing algorithm used to sign the certificate. Default value is SHA256.
    /// </summary>
    public Oid2 HashingAlgorithm { get; set; } = new(AlgorithmOid.SHA256, false);
    /// <summary>
    /// Gets or sets a value that indicates whether PKCS#1 v2.1 is used.
    /// </summary>
    public Boolean AlternateSignatureFormat { get; set; }
    /// <summary>
    /// Gets or sets a friend name for certificate.
    /// </summary>
    public String? FriendlyName { get; set; }
    /// <summary>
    /// Gets an asymmetric key pair generator. Use this property to configure asymmetric key generation options.
    /// </summary>
    public X509PrivateKeyBuilder PrivateKeyInfo { get; } = new();

    void generateSerialNumber() {
        if (String.IsNullOrWhiteSpace(SerialNumber)) {
            using HashAlgorithm hasher = CryptographyUtils.GetHasher(HashAlgorithmName.MD5);
            serialNumber = hasher.ComputeHash(Guid.NewGuid().ToByteArray());
        } else {
            serialNumber = AsnFormatter.StringToBinary(SerialNumber!, EncodingType.Hex);
        }
    }
    void validateDates(X509Certificate2? signer) {
        if (signer == null) {
            if (NotAfter <= NotBefore) {
                NotAfter = NotBefore.AddYears(1);
            }
        } else {
            if (NotBefore < signer.NotBefore) {
                NotBefore = signer.NotBefore;
            }

            if (NotAfter > signer.NotAfter) {
                NotAfter = signer.NotAfter;
            }
        }
    }
    // generates SKI and optionally AKI
    void generateKeyIdentifiers(X509Certificate2? signer) {
        using (HashAlgorithm hasher = CryptographyUtils.GetHasher(HashAlgorithmName.SHA1)) {
            Byte[] hash = hasher.ComputeHash(PrivateKeyInfo.GetPublicKey().EncodedKeyValue.RawData);
            var ext = new X509SubjectKeyIdentifierExtension(hash, false);
            _extensions.Add(ext);
        }
        if (signer != null) {
            var ext = new X509AuthorityKeyIdentifierExtension(signer, AuthorityKeyIdentifierType.KeyIdentifier, false);
            _extensions.Add(ext);
        }
    }
    void processExtensions() {
        foreach (X509Extension extension in Extensions) {
            if (_excludedExtensions.Contains(extension.Oid.Value)) {
                continue;
            }
            _extensions.Add(extension.ConvertExtension());
        }
        finalExtensions = _extensions.Duplicate();
    }
    void preGenerate(X509Certificate2? signer) {
        PrivateKeyInfo.Create();
        generateSerialNumber();
        validateDates(signer);
        generateKeyIdentifiers(signer);
        processExtensions();
    }
    void setFriendlyName(X509Certificate2 cert) {
        if (String.IsNullOrWhiteSpace(FriendlyName)) {
            return;
        }
        Byte[] stringBytes = Encoding.Unicode.GetBytes(FriendlyName + "\0");
        using Wincrypt.CRYPTOAPI_BLOB blob = Wincrypt.CRYPTOAPI_BLOB.FromBinaryData(stringBytes);
        using SafeCryptoApiBlobContext blobPtr = blob.GetSafeContext();
        Crypt32.CertSetCertificateContextProperty(cert.Handle, X509CertificatePropertyType.FriendlyName, 0, blobPtr.DangerousGetHandle());
    }
    void postGenerate(X509Certificate2 cert) {
        // write key info to cert property
        var keyInfo = new Wincrypt.CRYPT_KEY_PROV_INFO {
            pwszProvName = PrivateKeyInfo.ProviderName,
            dwProvType = PrivateKeyInfo.ProviderType,
            pwszContainerName = PrivateKeyInfo.KeyContainerName,
            dwKeySpec = PrivateKeyInfo.KeySpec
        };
        if (PrivateKeyInfo.MachineContext) {
            keyInfo.dwFlags = nCrypt2.NCRYPT_MACHINE_KEY_FLAG;
        }
        using var handle = new SafeUnmanagedContext<Wincrypt.CRYPT_KEY_PROV_INFO>(keyInfo);
        Crypt32.CertSetCertificateContextProperty(cert.Handle, X509CertificatePropertyType.ProviderInfo, 0, handle.DangerousGetHandle());
        PrivateKeyInfo.Dispose();
        // friendly name
        setFriendlyName(cert);
    }
    CryptSigner createSigner(X509Certificate2? signer, AsymmetricKeyPair? keyPair) {
        Oid hashAlgorithm = HashingAlgorithm.ToOid();
        if (signer is null) {
            // alternate signature format: RSASSA-PSS for RSA keys and specifiedECDSA for ECDSA keys
            return CryptSigner.CreateSigner(keyPair!, keyPair!.CreateSignatureScheme(hashAlgorithm, AlternateSignatureFormat));
        }
        // the signer owns the key that it acquires from the certificate. The public key pair is used only to build the scheme.
        using AsymmetricKeyPair publicKeyPair = signer.PublicKey.GetAsymmetricKeyPair();

        return CryptSigner.CreateSigner(signer, publicKeyPair.CreateSignatureScheme(hashAlgorithm, AlternateSignatureFormat));
    }
    X509Certificate2 build(X509Certificate2? signer) {
        // self-signed certificate is signed by the generated key. Otherwise, the key is acquired from the signer certificate.
        using AsymmetricKeyPair? keyPair = signer is null ? PrivateKeyInfo.OpenPrivateKey() : null;
        using CryptSigner signerInfo = createSigner(signer, keyPair);
        // initialize from v3 version
        var rawData = new List<Byte>(_versionBytes);
        // serial number
        rawData.AddRange(Asn1Utils.Encode(serialNumber, (Byte)Asn1Type.INTEGER));
        // algorithm identifier
        rawData.AddRange(signerInfo.GetAlgorithmIdentifier().RawData);
        // issuer
        rawData.AddRange(signer == null
            ? SubjectName!.RawData
            : signer.SubjectName.RawData);
        // NotBefore and NotAfter
        List<Byte> date = Asn1DateTime.CreateRfcDateTime(NotBefore).GetRawData().ToList();
        date.AddRange(Asn1DateTime.CreateRfcDateTime(NotAfter).GetRawData());
        rawData.AddRange(Asn1Utils.Encode(date.ToArray(), 48));
        // subject
        rawData.AddRange(SubjectName!.RawData);
        rawData.AddRange(PrivateKeyInfo.GetPublicKey().Encode());
        rawData.AddRange(Asn1Utils.Encode(finalExtensions.Encode(), 0xa3));
        var blob = new SignedContentBlob(Asn1Utils.Encode(rawData.ToArray(), 48), ContentBlobType.ToBeSignedBlob);
        blob.Sign(signerInfo);
        return new X509Certificate2(blob.Encode());
    }

    /// <summary>
    /// Creates, signs and encodes certificate object.
    /// </summary>
    /// <param name="signer">Optional signer certificate. If null, a self-signed certificate is generated.</param>
    /// <returns>A signed certificate.</returns>
    public X509Certificate2 Build(X509Certificate2? signer = null) {
        if (SubjectName is null) {
            throw new InvalidOperationException("Subject name is not set.");
        }
        preGenerate(signer);
        X509Certificate2 cert = build(signer);
        postGenerate(cert);
        return cert;
    }
}