#nullable enable
using System;
using System.Security.Cryptography.X509Certificates;
using SysadminsLV.PKI.Cryptography;

namespace SysadminsLV.PKI.Tools.MessageOperations;

/// <summary>
/// Represents the utility which can be used to sign arbitrary data or verify existing signatures by using
/// asymmetric encryption.
/// </summary>
/// <remarks>
/// This class is a thin wrapper over <see cref="CryptSigner"/> and exists for backward compatibility only.
/// </remarks>
[Obsolete("Use CryptSigner.CreateSigner and CryptSigner.CreateVerifier instead.")]
public class MessageSigner : CryptSigner {
    /// <summary>
    /// Initializes a new instance of the <strong>MessageSigner</strong> class from signer certificate and
    /// default hash algorithm. Default hash algorithm is SHA256.
    /// </summary>
    /// <param name="signer">Signer certificate with associated private key.</param>
    /// <exception cref="ArgumentNullException"><strong>signer</strong> parameter is null.</exception>
    public MessageSigner(X509Certificate2 signer) : base(signer) { }
    /// <summary>
    /// Initializes a new instance of the <strong>MessageSigner</strong> class from signer certificate and
    /// client-provided hash algorithm.
    /// </summary>
    /// <param name="signer">Signer certificate with associated private key.</param>
    /// <param name="hashAlgorithm">
    /// Hash algorithm that is used to calculate the hash during signing or signature verification
    /// processes.
    /// </param>
    /// <exception cref="ArgumentException">
    ///     <strong>hashAlgorithm</strong> parameter contains invalid hash algorithm identifier.
    /// </exception>
    /// <exception cref="ArgumentNullException">
    /// <strong>signer</strong> and/or <strong>hashAlgorithm</strong> parameter is null.
    /// </exception>
    /// <remarks>Hash algorithm is ignored for DSA keys and is automatically set to 'SHA1'.</remarks>
    public MessageSigner(X509Certificate2 signer, Oid2 hashAlgorithm)
        : base(signer, (hashAlgorithm ?? throw new ArgumentNullException(nameof(hashAlgorithm))).ToOid()) { }
}
