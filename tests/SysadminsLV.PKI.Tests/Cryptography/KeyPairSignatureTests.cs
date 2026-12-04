using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.PKI.Cryptography;

namespace SysadminsLV.PKI.Tests.Cryptography;

[TestClass]
public class KeyPairSignatureTests {
    static readonly Byte[] _data = [1, 2, 3, 4, 5, 6, 7, 8];
    static readonly Oid _sha256 = new(AlgorithmOid.SHA256);
    static readonly Oid _sha1 = new(AlgorithmOid.SHA1);
    static readonly Oid _sha384 = new(AlgorithmOid.SHA384);
    static readonly Oid _sha512 = new(AlgorithmOid.SHA512);

    static Byte[] hashData(Byte[] data) {
        using var sha = SHA256.Create();
        return sha.ComputeHash(data);
    }
    static ECDsa createEcdsa(String curve) {
        return ECDsa.Create(ECCurve.CreateFromFriendlyName(curve));
    }

    [TestMethod]
    [DataRow("nistP256", 256)]
    [DataRow("nistP384", 384)]
    [DataRow("nistP521", 521)]
    public void EcdsaSignVerifyAndWireFormat(String curve, Int32 keySize) {
        using ECDsa ecdsa = createEcdsa(curve);
        using var priv = new ECDsaPrivateKey(ecdsa);
        using var pub = new ECDsaPublicKey(ecdsa);
        Assert.AreEqual(keySize, priv.KeySize);

        Byte[] raw = priv.SignData(_data, _sha256);
        Assert.IsTrue(priv.VerifyData(_data, raw, _sha256));
        Assert.IsTrue(pub.VerifyData(_data, raw, _sha256));

        Byte[] encoded = priv.EncodeSignature(raw);
        // wire format is DER SEQUENCE of two INTEGERs
#if NET
        Assert.IsTrue(ecdsa.VerifyData(_data, encoded, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
#endif
        CollectionAssert.AreEqual(raw, pub.DecodeSignature(encoded));

        raw[0] ^= 0xff;
        Assert.IsFalse(pub.VerifyData(_data, raw, _sha256));
    }
    [TestMethod]
    public void EcdsaDecodePadsShortIntegers() {
        using ECDsa ecdsa = createEcdsa("nistP256");
        using var key = new ECDsaPublicKey(ecdsa);
        // r has leading zeros (shorter DER integer), s has high bit set (extra 0 in DER)
        var raw = new Byte[64];
        raw[2] = 0x11;
        raw[31] = 0x22;
        raw[32] = 0x80;
        raw[63] = 0x33;
        Byte[] encoded = key.EncodeSignature(raw);
        CollectionAssert.AreEqual(raw, key.DecodeSignature(encoded));
    }
    [TestMethod]
    public void PublicOnlyKeyCannotSign() {
        using ECDsa ecdsa = createEcdsa("nistP256");
        using var pub = new ECDsaPublicKey(ecdsa);
        Assert.IsTrue(pub.PublicOnly);
        Assert.ThrowsExactly<InvalidOperationException>(() => pub.SignData(_data, _sha256));
    }
    [TestMethod]
    public void EcdsaAcceptsSpecifiedSchemeAndRejectsRsaSchemes() {
        using ECDsa ecdsa = createEcdsa("nistP256");
        using var key = new ECDsaPrivateKey(ecdsa);
        SignatureScheme specified = SignatureScheme.CreateSpecifiedEcdsa(_sha256);
        Byte[] raw = key.SignData(_data, specified);
        Assert.IsTrue(key.VerifyData(_data, raw, specified));
        // classic and specified ECDSA produce interchangeable signatures
        Assert.IsTrue(key.VerifyData(_data, raw, _sha256));
        Assert.ThrowsExactly<NotSupportedException>(() => key.SignData(_data, SignatureScheme.CreatePss(_sha256)));
        Assert.ThrowsExactly<NotSupportedException>(() => key.SignData(_data, SignatureScheme.CreateNoSign(_sha256)));
    }

    [TestMethod]
    public void RsaPkcs1SignVerify() {
        using RSA rsa = RSA.Create(2048);
        using var priv = new RsaPrivateKey(rsa);
        using var pub = new RsaPublicKey(rsa);
        Assert.AreEqual(2048, priv.KeySize);
        Assert.AreEqual(2048, pub.KeySize);

        Byte[] sig = priv.SignData(_data, _sha256);
        Assert.IsTrue(pub.VerifyData(_data, sig, _sha256));
        Assert.IsTrue(rsa.VerifyData(_data, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        // RSA signature is stored as is
        CollectionAssert.AreEqual(sig, priv.EncodeSignature(sig));
        CollectionAssert.AreEqual(sig, priv.DecodeSignature(sig));
        sig[0] ^= 0xff;
        Assert.IsFalse(pub.VerifyData(_data, sig, _sha256));
    }
    [TestMethod]
    public void RsaPssUsesHashLengthSalt() {
        using RSA rsa = RSA.Create(2048);
        using var key = new RsaPrivateKey(rsa);
        SignatureScheme pss = SignatureScheme.CreatePss(_sha256);
        Byte[] sig = key.SignData(_data, pss);
        Assert.IsTrue(key.VerifyData(_data, sig, pss));
        Assert.IsTrue(rsa.VerifyData(_data, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
        // PSS signature is not valid as PKCS#1 signature
        Assert.IsFalse(key.VerifyData(_data, sig, _sha256));
    }
    [TestMethod]
    public void RsaPssRejectsNonDefaultSaltAndMismatchedHash() {
        using RSA rsa = RSA.Create(2048);
        using var key = new RsaPrivateKey(rsa);
        Assert.ThrowsExactly<NotSupportedException>(() => key.SignData(_data, SignatureScheme.CreatePss(new RsaPssParameters(_sha256, 20))));
        Assert.ThrowsExactly<NotSupportedException>(() => key.VerifyData(_data, new Byte[256], SignatureScheme.CreatePss(new RsaPssParameters(_sha256, 0))));
        // salt length of SHA1 is 20, but SHA256 salt is required for SHA256 hash
        Assert.ThrowsExactly<NotSupportedException>(() => key.SignData(_data, SignatureScheme.CreatePss(new RsaPssParameters(_sha1, 32))));
        Assert.ThrowsExactly<NotSupportedException>(() => key.SignData(_data, SignatureScheme.CreateSpecifiedEcdsa(_sha256)));
    }

    [TestMethod]
    public void DsaSignVerifyAndWireFormat() {
        using DSA dsa = DSA.Create(1024);
        using var priv = new DsaPrivateKey(dsa);
        using var pub = new DsaPublicKey(dsa);
        Assert.AreEqual(1024, priv.KeySize);

        Byte[] raw = priv.SignData(_data, _sha1);
        Assert.AreEqual(40, raw.Length);
        Assert.IsTrue(pub.VerifyData(_data, raw, _sha1));
        Byte[] encoded = priv.EncodeSignature(raw);
#if NET
        Assert.IsTrue(dsa.VerifyData(_data, encoded, HashAlgorithmName.SHA1, DSASignatureFormat.Rfc3279DerSequence));
#endif
        CollectionAssert.AreEqual(raw, pub.DecodeSignature(encoded));
        Assert.ThrowsExactly<NotSupportedException>(() => priv.SignData(_data, SignatureScheme.CreatePss(_sha1)));
    }

    [TestMethod]
    public void SignHashAndSignDataAreConsistent() {
        using RSA rsa = RSA.Create(2048);
        using var key = new RsaPrivateKey(rsa);
        Byte[] hash = hashData(_data);
        Byte[] sig = key.SignHash(hash, _sha256);
        Assert.IsTrue(key.VerifyData(_data, sig, _sha256));
        Assert.IsTrue(key.VerifyHash(hash, sig, _sha256));
    }

    [TestMethod]
    public void CryptSignerWithKeyPairDoesNotDisposeCallerKey() {
        using ECDsa ecdsa = createEcdsa("nistP256");
        using var key = new ECDsaPrivateKey(ecdsa);
        using (var signer = CryptSigner.CreateSigner(key, _sha256)) {
            Byte[] sig = signer.SignData(_data);
            Assert.IsTrue(signer.VerifyData(_data, sig));
        }
        // the key pair remains usable after signer is disposed
        Byte[] sig2 = key.SignData(_data, _sha256);
        Assert.IsTrue(key.VerifyData(_data, sig2, _sha256));
    }
    [TestMethod]
    public void CryptSignerWithPublicKeyCannotSign() {
        using ECDsa ecdsa = createEcdsa("nistP256");
        using var pub = new ECDsaPublicKey(ecdsa);
        using var signer = CryptSigner.CreateSigner(pub, _sha256);
        Assert.ThrowsExactly<InvalidOperationException>(() => signer.SignData(_data));
    }
    [TestMethod]
    public void CryptSignerPssWithNonDefaultSaltIsNotSupported() {
        using RSA rsa = RSA.Create(2048);
        using var key = new RsaPrivateKey(rsa);
        using CryptSigner signer = CryptSigner.CreateSigner(key, SignatureScheme.CreatePss(new RsaPssParameters(_sha256, 20)));
        Assert.ThrowsExactly<NotSupportedException>(() => signer.SignData(_data));
    }
    [TestMethod]
    public void CryptSignerSignatureSchemeDrivesAlgorithmIdentifier() {
        using RSA rsa = RSA.Create(2048);
        using var key = new RsaPrivateKey(rsa);
        using var signer = CryptSigner.CreateSigner(key, _sha256);
        Assert.AreEqual(AlgorithmOid.SHA256_RSA, signer.GetAlgorithmIdentifier().AlgorithmId.Value);

        signer.SignatureScheme = SignatureScheme.CreatePss(_sha384);
        Assert.AreEqual(AlgorithmOid.SHA384, signer.HashingAlgorithm!.Value);
        Assert.AreEqual(AlgorithmOid.RSA_PSS, signer.GetAlgorithmIdentifier().AlgorithmId.Value);
        Byte[] sig = signer.SignData(_data);
        Assert.AreEqual(AlgorithmOid.RSA_PSS, signer.SignatureAlgorithm.Value);
        Assert.IsTrue(signer.VerifyData(_data, sig));
        // changing the hash algorithm rebuilds the scheme and keeps its kind
        signer.HashingAlgorithm = _sha256;
        Assert.AreEqual(AlgorithmOid.SHA256, signer.SignatureScheme.HashAlgorithm!.Value);
        Assert.AreEqual(AlgorithmOid.RSA_PSS, signer.SignatureAlgorithm.Value);
        Assert.IsTrue(signer.VerifyData(_data, signer.SignData(_data)));
        signer.HashingAlgorithm = _sha384;

        signer.SignatureScheme = null!;
        Assert.AreEqual(AlgorithmOid.SHA384_RSA, signer.SignatureScheme.AlgorithmId.Value);
        Assert.AreEqual(AlgorithmOid.SHA384_RSA, signer.GetAlgorithmIdentifier().AlgorithmId.Value);
    }
    [TestMethod]
    public void CryptSignerRejectsIncompatibleSignatureScheme() {
        using ECDsa ecdsa = createEcdsa("nistP256");
        using var key = new ECDsaPrivateKey(ecdsa);
        using var signer = CryptSigner.CreateSigner(key, _sha256);
        Assert.ThrowsExactly<NotSupportedException>(() => signer.SignatureScheme = SignatureScheme.CreatePss(_sha256));
        Assert.AreEqual(AlgorithmOid.SHA256_ECDSA, signer.GetAlgorithmIdentifier().AlgorithmId.Value);
        // ECDSA identifier has no parameters
        Assert.IsNull(signer.GetAlgorithmIdentifier().Parameters);

        signer.SignatureScheme = SignatureScheme.CreateSpecifiedEcdsa(_sha256);
        Byte[] sig = signer.SignData(_data);
        Assert.IsTrue(signer.VerifyData(_data, sig));
        Assert.AreEqual(AlgorithmOid.ECDSA_SPECIFIED, signer.GetAlgorithmIdentifier().AlgorithmId.Value);
    }
    [TestMethod]
    public void CryptSignerWithNoSignSchemeCannotSign() {
        using RSA rsa = RSA.Create(2048);
        using var key = new RsaPrivateKey(rsa);
        using var signer = CryptSigner.CreateSigner(key, SignatureScheme.CreateNoSign(_sha256));
        Assert.IsTrue(signer.SignatureScheme.IsNoSign);
        Assert.AreEqual(AlgorithmOid.SHA256, signer.HashingAlgorithm!.Value);
        Assert.ThrowsExactly<NotSupportedException>(() => signer.SignData(_data));
        // verification compares the plain hash
        Byte[] hash = hashData(_data);
        Assert.IsTrue(signer.VerifyData(_data, hash));
        Assert.IsFalse(signer.VerifyData(_data, new Byte[hash.Length]));
        // the hash algorithm can be changed, the scheme remains NoSign
        signer.HashingAlgorithm = _sha384;
        Assert.IsTrue(signer.SignatureScheme.IsNoSign);
        Assert.AreEqual(AlgorithmOid.SHA384, signer.HashingAlgorithm!.Value);
        // reset returns key-based scheme
        signer.SignatureScheme = null!;
        Assert.AreEqual(AlgorithmOid.SHA384_RSA, signer.SignatureAlgorithm.Value);
        Assert.IsTrue(signer.VerifyData(_data, signer.SignData(_data)));
    }
    [TestMethod]
    public void CryptSignerSchemeConstructorValidatesKeyAlgorithm() {
        using RSA rsa = RSA.Create(2048);
        using var key = new RsaPrivateKey(rsa);
        using var signer = CryptSigner.CreateSigner(key, SignatureScheme.CreatePss(_sha256));
        Assert.AreEqual(AlgorithmOid.RSA_PSS, signer.SignatureAlgorithm.Value);
        Assert.IsTrue(signer.VerifyData(_data, signer.SignData(_data)));
        Assert.ThrowsExactly<NotSupportedException>(() => CryptSigner.CreateSigner(key, SignatureScheme.CreateSpecifiedEcdsa(_sha256)));
        Assert.ThrowsExactly<ArgumentNullException>(() => CryptSigner.CreateSigner(key, (SignatureScheme)null!));
    }
    [TestMethod]
    public void CryptSignerAcceptsSignatureAlgorithmAsHashAlgorithm() {
        using RSA rsa = RSA.Create(2048);
        using var key = new RsaPrivateKey(rsa);
        using var signer = CryptSigner.CreateSigner(key, new Oid(AlgorithmOid.SHA384_RSA));
        Assert.AreEqual(AlgorithmOid.SHA384, signer.HashingAlgorithm!.Value);
        Assert.ThrowsExactly<ArgumentException>(() => CryptSigner.CreateSigner(key, new Oid("1.2.3.4.5")));
    }
    [TestMethod]
    #pragma warning disable CS0618
    public void CryptSignerLegacyPaddingAndSaltMapToScheme() {
        using RSA rsa = RSA.Create(2048);
        using var key = new RsaPrivateKey(rsa);
        using var signer = CryptSigner.CreateSigner(key, _sha256);
        Assert.AreEqual(32, signer.PssSaltByteCount);
        signer.PaddingScheme = RSASignaturePadding.Pss;
        Assert.AreEqual(AlgorithmOid.RSA_PSS, signer.SignatureAlgorithm.Value);
        Assert.AreEqual(RSASignaturePadding.Pss, signer.PaddingScheme);
        signer.HashingAlgorithm = _sha512;
        Assert.AreEqual(64, signer.PssSaltByteCount);
        signer.PssSaltByteCount = 64;
        Assert.ThrowsExactly<NotSupportedException>(() => signer.PssSaltByteCount = 20);
        signer.PaddingScheme = RSASignaturePadding.Pkcs1;
        Assert.AreEqual(AlgorithmOid.SHA512_RSA, signer.SignatureAlgorithm.Value);
    }
    #pragma warning restore CS0618
    sealed class TrackingSigner(X509Certificate2 certificate, Oid hash) : CryptSigner(certificate, hash) {
        public Int32 AcquireCount { get; private set; }
        protected override AsymmetricKeyPair? AcquirePrivateKeyPair(X509Certificate2 certificate) {
            AcquireCount++;
            return base.AcquirePrivateKeyPair(certificate);
        }
    }
    [TestMethod]
    public void CryptSignerAcquiresPrivateKeyLazilyThroughOverride() {
        using ECDsa ecdsa = createEcdsa("nistP256");
        var req = new CertificateRequest("CN=test", ecdsa, HashAlgorithmName.SHA256);
        using X509Certificate2 cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        using var signer = new TrackingSigner(cert, _sha256);
        Assert.AreEqual(0, signer.AcquireCount);
        Byte[] sig = signer.SignData(_data);
        signer.SignData(_data);
        Assert.AreEqual(1, signer.AcquireCount);
        Assert.IsTrue(signer.VerifyData(_data, sig));
    }
    [TestMethod]
    public void SignedBlobRoundTripsForEcdsaAndRsa() {
        using ECDsa ecdsa = createEcdsa("nistP384");
        using var ecKey = new ECDsaPrivateKey(ecdsa);
        using RSA rsa = RSA.Create(2048);
        using var rsaKey = new RsaPrivateKey(rsa);
        foreach (AsymmetricKeyPair key in new AsymmetricKeyPair[] { ecKey, rsaKey }) {
            using var signer = CryptSigner.CreateSigner(key, _sha256);
            var blob = new SignedContentBlob(new Byte[] { 0x30, 0x03, 0x02, 0x01, 0x05 }, ContentBlobType.ToBeSignedBlob);
            blob.Sign(signer);
            Byte[] encoded = blob.Encode();
            var parsed = new SignedContentBlob(encoded, ContentBlobType.SignedBlob);
            Byte[] signature = key.DecodeSignature(parsed.Signature.GetValue().ToArray());
            Assert.IsTrue(key.VerifyData(parsed.ToBeSignedData, signature, _sha256));
        }
    }
}
