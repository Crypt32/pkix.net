using System;

namespace SysadminsLV.PKI.Cryptography.X509Certificates;

/// <summary>
/// Syntax check of dotted-decimal object identifier strings. Used by creating constructors only; decoders accept
/// whatever is structurally valid ASN.1.
/// </summary>
static class OidSyntax {
    // dotted decimal, at least two arcs, no leading zeros, first arc 0..2, second arc 0..39 under arcs 0 and 1.
    // Arcs are unbounded integers (for example 2.25.[UUID as decimal]), so they are checked as text.
    public static Boolean IsValid(String? oid) {
        if (oid is null) {
            return false;
        }
        String[] arcs = oid.Split('.');
        if (arcs.Length < 2) {
            return false;
        }
        foreach (String arc in arcs) {
            if (arc.Length == 0 || (arc.Length > 1 && arc[0] == '0')) {
                return false;
            }
            foreach (Char c in arc) {
                if (c is < '0' or > '9') {
                    return false;
                }
            }
        }
        if (arcs[0].Length != 1 || arcs[0][0] > '2') {
            return false;
        }
        // arc 2 has no limit on the second arc; arcs 0 and 1 allow 0..39
        if (arcs[0][0] < '2') {
            String second = arcs[1];
            if (second.Length > 2 || (second.Length == 2 && second[0] > '3')) {
                return false;
            }
        }

        return true;
    }
}
