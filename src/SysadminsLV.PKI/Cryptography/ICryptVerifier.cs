#nullable enable
using System;
using System.Security.Cryptography;

namespace SysadminsLV.PKI.Cryptography;

/// <summary>
/// Represents cryptographic signature validation object contract. Objects that implement this contract are
/// released by calling <see cref="IDisposable.Dispose"/> method.
/// </summary>
public interface ICryptVerifier : IDisposable {
    /// <summary>
    /// Gets public key algorithm.
    /// </summary>
    Oid PublicKeyAlgorithm { get; }
    /// <summary>
    /// Gets or sets the hashing algorithm that is used to calculate the hash during signing or signature verification
    /// processes.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is null.</exception>
    /// <remarks>
    /// The getter returns <strong>null</strong> if the signature algorithm doesn't use a separate hash algorithm, for example
    /// ML-DSA and SLH-DSA, which hash the message internally. The setter doesn't accept null.
    /// </remarks>
    Oid? HashingAlgorithm { get; set; }
    /// <summary>
    /// Gets resulting signature algorithm identifier.
    /// </summary>
    Oid SignatureAlgorithm { get; }
    /// <summary>
    /// Gets or sets the signature scheme: signature algorithm, its parameters and the hash algorithm.
    /// Assigning <strong>null</strong> resets the object to the default scheme of the key algorithm.
    /// </summary>
    /// <exception cref="NotSupportedException">The scheme is not applicable to the key algorithm.</exception>
    SignatureScheme SignatureScheme { get; set; }
    /// <summary>
    /// Verifies that the specified signature matches the specified data.
    /// </summary>
    /// <param name="message">The data that was signed.</param>
    /// <param name="signature">The signature data to be verified.</param>
    /// <exception cref="ArgumentNullException">
    /// <strong>message</strong> or <strong>signature</strong> parameter is null.
    /// </exception>
    /// <returns>
    /// <strong>True</strong> if signature is valid, otherwise <strong>False</strong>.
    /// </returns>
    Boolean VerifyData(Byte[] message, Byte[] signature);
    /// <summary>
    /// Verifies that the specified signature matches the specified hash.
    /// </summary>
    /// <param name="hash">The hash value of the signed data.</param>
    /// <param name="signature">The signature data to be verified.</param>
    /// <exception cref="ArgumentNullException">
    /// <strong>hash</strong> or <strong>signature</strong> parameter is null.
    /// </exception>
    /// <exception cref="NotSupportedException">The signature algorithm doesn't support pre-computed hashes.</exception>
    /// <returns>
    /// <strong>True</strong> if hash matches the one stored in signature, otherwise <strong>False</strong>.
    /// </returns>
    [Obsolete("Use VerifyData instead. Verifying pre-computed hashes is not supported by all signature algorithms.")]
    Boolean VerifyHash(Byte[] hash, Byte[] signature);
}
