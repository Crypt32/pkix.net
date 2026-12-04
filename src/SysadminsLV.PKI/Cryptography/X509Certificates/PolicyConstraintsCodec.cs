#nullable enable
using System;
using System.Numerics;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;

namespace SysadminsLV.PKI.Cryptography.X509Certificates;

/// <summary>
/// Encoder and decoder of the <c>PolicyConstraints</c> structure. It is shared by Certificate Policy Constraints
/// and Application Policy Constraints extensions, which have identical syntax.
/// </summary>
/// <remarks>
/// <code>
/// PolicyConstraints ::= SEQUENCE {
///     requireExplicitPolicy [0] SkipCerts OPTIONAL,
///     inhibitPolicyMapping  [1] SkipCerts OPTIONAL }
/// </code>
/// RFC 5280 requires at least one field to be present, so an empty sequence is rejected.
/// </remarks>
static class PolicyConstraintsCodec {
    const Byte REQUIRE_EXPLICIT_POLICY_TAG = 0x80;
    const Byte INHIBIT_POLICY_MAPPING_TAG = 0x81;

    // encoding is strict: at least one value is required and negative values are rejected (SkipCerts is INTEGER 0..MAX).
    public static Byte[] Encode(Int32? explicitPolicy, Int32? inhibitPolicy) {
        if (explicitPolicy == null && inhibitPolicy == null) {
            throw new ArgumentException("All parameters 'explicitPolicy' and 'inhibitPolicy' cannot be NULL.");
        }
        if (explicitPolicy < 0) {
            throw new ArgumentOutOfRangeException(nameof(explicitPolicy), explicitPolicy, "Value cannot be negative.");
        }
        if (inhibitPolicy < 0) {
            throw new ArgumentOutOfRangeException(nameof(inhibitPolicy), inhibitPolicy, "Value cannot be negative.");
        }
        var builder = Asn1Builder.Create();
        if (explicitPolicy != null) {
            builder.AddImplicit(0, encodeSkipCerts(explicitPolicy.Value), false);
        }
        if (inhibitPolicy != null) {
            builder.AddImplicit(1, encodeSkipCerts(inhibitPolicy.Value), false);
        }

        return builder.GetEncoded();
    }
    // SkipCerts is INTEGER; AddImplicit replaces the tag of the encoded INTEGER with the context-specific one.
    static ReadOnlySpan<Byte> encodeSkipCerts(Int32 value) {
        return new Asn1Integer(value).GetRawDataAsMemory().Span;
    }

    // decoding is lenient on values: negative and non-minimally encoded INTEGERs are accepted,
    // values that do not fit Int32 are rejected.
    public static void Decode(ReadOnlyMemory<Byte> rawData, out Int32? requireExplicitPolicy, out Int32? inhibitPolicyMapping) {
        var asn = new Asn1Reader(rawData);
        if (asn.Tag != 0x30 || asn.TagLength != rawData.Length || !asn.MoveNext()) {
            throw new Asn1InvalidTagException(asn.Offset);
        }
        requireExplicitPolicy = null;
        inhibitPolicyMapping = null;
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