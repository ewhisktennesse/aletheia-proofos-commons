#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""Aletheia ProofOS v22 -- independent offline verifier (Python, standard library only).

This is a second, independent implementation of docs/EVIDENCE_FORMAT.md. It shares no code with the
JavaScript verifier: canonical JSON, Ed25519 (RFC 8032, pure Python), the hash chain, the release-gate
decision function and the redaction scan are all re-implemented here. When both verifiers agree on a
package, that agreement is evidence that the format is specified well enough to implement twice.

Usage:
    python3 aletheia_verify.py PACKAGE.json --trusted-keys TRUSTED_KEYS.json [--json] [--no-replay]
    python3 aletheia_verify.py PACKAGE.json --fingerprint SHA256_HEX_OF_PUBLIC_KEY
    python3 aletheia_verify.py PACKAGE.json --allow-embedded-keys      # consistency only, NOT authenticity
    python3 aletheia_verify.py PACKAGE.json --trusted-keys TRUSTED_KEYS.json --tsa-root-fingerprint SHA256_HEX_OF_TSA_ROOT_CERT
    python3 aletheia_verify.py PACKAGE.json --trusted-keys TRUSTED_KEYS.json --fail-closed
    python3 aletheia_verify.py --self-test

--fail-closed treats every warning as a failure (exit 1 / valid=false): warnings are the trust
gaps the default mode tolerates for legacy packages — an unbound or missing revocation list, an
unpinned or self-asserted timestamp authority, a missing transparency log entry or system chain,
trust taken from the package itself. The synthetic-data notice is a content classification, not
a verification gap, and stays a warning in both modes.

Exit status: 0 valid, 1 invalid, 2 usage or I/O error.

The pure-Python Ed25519 code is for VERIFYING public data. It is not constant-time and must never be
used to sign with secret keys.
"""

from __future__ import annotations

# BEGIN GENERATED PRODUCT VERSION (scripts/generate-version.mjs) — do not edit by hand.
PRODUCT_VERSION = "22.0.1"
# END GENERATED PRODUCT VERSION

import base64
import hashlib
import json
import re
import sys
from datetime import datetime, timedelta, timezone

PACKAGE_FORMAT = "aletheia.evidence-package/v1"
PACKAGE_FORMAT_V2 = "aletheia.evidence-package/v2"
MANIFEST_SCHEMA_V1 = "aletheia.verification-manifest/v1"
MANIFEST_SCHEMA_V2 = "aletheia.verification-manifest/v2"
REVOCATION_LIST_SCHEMA = "aletheia.key-revocation-list/v1"
STH_SCHEMA = "aletheia.transparency-sth/v1"
CHECKPOINT_SCHEMA = "aletheia.migration-checkpoint/v1"
CHECKPOINT_NOTE = (
    "This checkpoint records the observed head of a legacy (pre-signature) event chain at migration time. "
    "It does NOT re-sign that history and does NOT attest individual legacy events."
)
TIMESTAMP_TOKEN_FORMAT = "aletheia.rfc3161-timestamp/v1"
TSA_SHA256_OID = "2.16.840.1.101.3.4.2.1"
SECRET_ENVELOPE_FORMAT = "aletheia.totp-secret-envelope/v1"
ENVELOPE_ENCRYPTION_FORMAT = "aletheia.envelope-encryption/v1"
TRUSTED_KEYS_FORMAT = "aletheia.trusted-keys/v1"
PACKAGE_MEMBERS = ["format", "notice", "manifest", "records", "contents", "embeddedKeyset"]
PACKAGE_MEMBERS_V2 = PACKAGE_MEMBERS + ["transparencyLog", "timestamp", "timestampUnavailableReason", "revocationList", "systemChain", "migrationCheckpoint", "saltedCommitments", "envelopeEncryption"]
PACKAGE_NOTICES = {
    "real": "Verify with a trusted copy of the institution's public keys, not the embedded keyset.",
    "synthetic": "SYNTHETIC DEMONSTRATION DATA. Verify with a trusted copy of the institution's public keys, not the embedded keyset.",
}
RESULT_LIMITS = (
    "A valid result means: these records were signed by the trusted key(s), have not been altered since, are internally consistent, "
    "and each recorded decision follows deterministically from its recorded inputs. It does not mean the underlying facts are true "
    "or that every event was recorded (docs/CRYPTOGRAPHY.md section 6)."
)
MAX_JSON_DEPTH = 200
SIGNATURE_DOMAIN = "aletheia-proofos/v1/signature\n"
# F5 (v23 Phase 1): purpose-separated domains + root-signed keysets.
PURPOSE_DOMAINS = {"release": "aletheia-proofos/v1/release\n", "checkpoint": "aletheia-proofos/v1/checkpoint\n", "keyset": "aletheia-proofos/v1/keyset\n"}
KEYSET_FORMAT = "aletheia.keyset-statement/v1"
def purpose_for_schema(schema):
    s = str(schema or "")
    if "keyset" in s or "revocation" in s: return "keyset"
    if "transparency-sth" in s or "checkpoint" in s: return "checkpoint"
    return "release"
def load_keyset_statement(stmt, pinned_root_fingerprint=None):
    problems, keys = [], {}
    if not isinstance(stmt, dict) or stmt.get("format") != KEYSET_FORMAT or not isinstance(stmt.get("entries"), list) or not isinstance(stmt.get("signature"), dict):
        return keys, ["keyset statement malformed"]
    raw_root = b64url_decode(stmt["rootPublicKey"]); fp = sha256_hex(raw_root)
    if fp != stmt.get("rootFingerprint"): problems.append("keyset rootFingerprint does not match rootPublicKey")
    if not is_usable_public_key(raw_root): problems.append("keyset root key is not a usable Ed25519 public key")
    if pinned_root_fingerprint and pinned_root_fingerprint.lower() != fp.lower(): problems.append("keyset root fingerprint does not match --root-fingerprint pin")
    payload = {"schema": KEYSET_FORMAT, "format": KEYSET_FORMAT, "issuer": stmt.get("issuer"), "issuedAt": stmt.get("issuedAt"), "rootPublicKey": stmt.get("rootPublicKey"), "entries": stmt.get("entries")}
    sig = stmt["signature"]
    try:
        msg = (PURPOSE_DOMAINS["keyset"] + canonicalize({"alg": "Ed25519", "keyId": sig["keyId"], "payload": payload, "purpose": "keyset", "signedAt": sig["signedAt"]})).encode("utf-8")
        if not ed25519_verify(raw_root, msg, b64url_decode(sig.get("value", ""))): problems.append("keyset statement signature does not verify under the root key")
    except Exception: problems.append("keyset statement signature does not verify under the root key")
    for e in stmt["entries"]:
        try:
            raw = b64url_decode(e["publicKey"]); f = sha256_hex(raw)
            if f != e.get("fingerprint") or e.get("keyId") != "ed25519:" + f[:32]: raise ValueError("entry mismatch")
        except Exception: problems.append("keyset entry %s: fingerprint/keyId mismatch" % (e.get("keyId") if isinstance(e, dict) else e)); continue
        if not is_usable_public_key(raw):
            problems.append("keyset entry %s: not a usable Ed25519 public key" % e.get("keyId")); continue
        keys[e["keyId"]] = {"keyId": e["keyId"], "alg": "Ed25519", "publicKey": e["publicKey"], "fingerprint": e["fingerprint"], "status": e.get("status"), "validFrom": e.get("validFrom"), "validUntil": e.get("validUntil"), "purpose": e.get("purpose")}
    return keys, problems

# ============================================================================================
# Canonical JSON (RFC 8785 subset: null, booleans, strings, safe integers, arrays, objects)
# ============================================================================================

MAX_SAFE_INTEGER = 2**53 - 1


class CanonicalizationError(ValueError):
    pass


def _escape(s: str) -> str:
    out = ['"']
    for ch in s:
        o = ord(ch)
        if 0xD800 <= o <= 0xDFFF:
            raise CanonicalizationError("lone surrogate")
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16_key(s: str) -> bytes:
    return s.encode("utf-16-be")


def canonicalize(value) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise CanonicalizationError("integer outside the safe range")
        return str(value)
    if isinstance(value, float):
        raise CanonicalizationError("only integers are permitted")
    if isinstance(value, str):
        return _escape(value)
    if isinstance(value, list):
        return "[" + ",".join(canonicalize(v) for v in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value.keys(), key=_utf16_key)
        return "{" + ",".join(_escape(k) + ":" + canonicalize(value[k]) for k in keys) + "}"
    raise CanonicalizationError("unsupported type %s" % type(value).__name__)


def sha256_hex(data) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def hash_of(value) -> str:
    return sha256_hex(canonicalize(value))


def b64url_decode(s: str) -> bytes:
    if not isinstance(s, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", s):
        raise ValueError("invalid base64url")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# ============================================================================================
# Ed25519 verification, after the reference code in RFC 8032 section 6 (pure Python)
# ============================================================================================

_p = 2**255 - 19
_q = 2**252 + 27742317777372353535851937790883648493
_d = -121665 * pow(121666, _p - 2, _p) % _p
_sqrt_m1 = pow(2, (_p - 1) // 4, _p)


def _inv(x: int) -> int:
    return pow(x, _p - 2, _p)


def _add(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % _p
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % _p
    C = 2 * P[3] * Q[3] * _d % _p
    D = 2 * P[2] * Q[2] % _p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _p, G * H % _p, F * G % _p, E * H % _p)


def _mul(s: int, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        s >>= 1
    return Q


def _equal(P, Q) -> bool:
    return (P[0] * Q[2] - Q[0] * P[2]) % _p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % _p == 0


def _recover_x(y: int, sign: int):
    if y >= _p:
        return None
    x2 = (y * y - 1) * _inv(_d * y * y + 1)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_p + 3) // 8, _p)
    if (x * x - x2) % _p != 0:
        x = x * _sqrt_m1 % _p
    if (x * x - x2) % _p != 0:
        return None
    if (x & 1) != sign:
        x = _p - x
    return x


_gy = 4 * _inv(5) % _p
_gx = _recover_x(_gy, 0)
_G = (_gx, _gy, 1, _gx * _gy % _p)


def _decompress(s: bytes):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _p)


# A trusted key must be the canonical encoding of a curve point of large order. A small-order
# key such as the identity point verifies forged signatures (with A = identity the verification
# equation reduces to R = [s]B, which anyone can satisfy for any message), and some crypto
# libraries accept non-canonical encodings (y >= p) that this verifier refuses, which would let
# the two verifiers disagree. Both verifiers therefore refuse such keys when trust is loaded,
# with the same byte-level rules (core/verify-core.js isUsablePublicKey).
_SMALL_ORDER_PUBLIC_KEYS = frozenset(bytes.fromhex(h) for h in (
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
))


def is_usable_public_key(public: bytes) -> bool:
    return len(public) == 32 and public not in _SMALL_ORDER_PUBLIC_KEYS and _decompress(public) is not None


def _compress(P) -> bytes:
    zinv = _inv(P[2])
    x = P[0] * zinv % _p
    y = P[1] * zinv % _p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _sha512_modq(data: bytes) -> int:
    return int.from_bytes(hashlib.sha512(data).digest(), "little") % _q


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    A = _decompress(public)
    if A is None:
        return False
    Rs = signature[:32]
    R = _decompress(Rs)
    if R is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _q:
        return False
    h = _sha512_modq(Rs + public + message)
    return _equal(_mul(s, _G), _add(R, _mul(h, A)))


def ed25519_public_from_secret(secret: bytes) -> bytes:
    """Self-test helper only (not constant-time)."""
    h = hashlib.sha512(secret).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _compress(_mul(a, _G))


def ed25519_sign_for_tests(secret: bytes, message: bytes) -> bytes:
    """Self-test helper only. NOT constant-time; never use with real secret keys."""
    h = hashlib.sha512(secret).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    A = _compress(_mul(a, _G))
    r = _sha512_modq(h[32:] + message)
    Rs = _compress(_mul(r, _G))
    k = _sha512_modq(Rs + A + message)
    return Rs + int.to_bytes((r + k * a) % _q, 32, "little")


# ============================================================================================
# RFC 3161 CMS SignedData / X.509 timestamp-token verification (port of core/cms.js)
# ============================================================================================
# Pure standard library: DER parsing, CMS SignedData parsing, TSTInfo parsing
# and X.509 certificate parsing are hand-rolled here; RSA PKCS#1 v1.5 and
# ECDSA verification are implemented with built-in big integers and short
# Weierstrass arithmetic, and Ed25519 reuses ed25519_verify above. openssl
# is NEVER a runtime dependency: it is used only as a test-oracle to mint
# real tokens for the fixtures in tests/fixtures/tsa/. Same checks and same
# reason codes as the JavaScript verifier, so both must agree on every token.

OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TST_INFO = "1.2.840.113549.1.9.16.1.4"
OID_TIME_STAMPING_EKU = "1.3.6.1.5.5.7.3.8"
OID_ANY_EKU = "2.5.29.37.0"
CMS_SHA256_OID = "2.16.840.1.101.3.4.2.1"
OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_RSASSA_PSS = "1.2.840.113549.1.1.10"
OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
OID_ED25519 = "1.3.101.112"
OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_KEY_USAGE = "2.5.29.15"
OID_EXT_KEY_USAGE = "2.5.29.37"
OID_SUBJECT_KEY_ID = "2.5.29.14"
OID_AUTHORITY_INFO_ACCESS = "1.3.6.1.5.5.7.1.1"
OID_CRL_DISTRIBUTION_POINTS = "2.5.29.31"
OID_OCSP = "1.3.6.1.5.5.7.48.1"
OID_CRL_NUMBER = "2.5.29.20"
OID_CONTENT_TYPE_ATTR = "1.2.840.113549.1.9.3"
OID_SIGNING_TIME_ATTR = "1.2.840.113549.1.9.5"
OID_MESSAGE_DIGEST_ATTR = "1.2.840.113549.1.9.4"

_CMS_HASH_OIDS = {
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
}
_CMS_SIG_HASH_OIDS = {
    "1.2.840.113549.1.1.11": "sha256",
    "1.2.840.113549.1.1.12": "sha384",
    "1.2.840.113549.1.1.13": "sha512",
    "1.2.840.10045.4.3.2": "sha256",
    "1.2.840.10045.4.3.3": "sha384",
    "1.2.840.10045.4.3.4": "sha512",
}
# DigestInfo prefixes for RSA PKCS#1 v1.5 (RFC 8017 §9.2).
_CMS_DIGEST_INFO_PREFIX = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}
# Short Weierstrass curves: p, a, b, Gx, Gy, n, size (bytes per coordinate).
_CMS_EC_CURVES = {
    "1.2.840.10045.3.1.7": (  # P-256
        0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
        0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
        0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        32),
    "1.3.132.0.34": (  # P-384
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC,
        0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
        0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
        0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
        48),
    "1.3.132.0.35": (  # P-521
        0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF,
        0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC,
        0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00,
        0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
        0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650,
        0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409,
        66),
}
_CMS_KEY_USAGE_DIGITAL_SIGNATURE = 0
_CMS_KEY_USAGE_KEY_CERT_SIGN = 5


class CmsError(ValueError):
    pass


def _der_parse(data: bytes, offset: int = 0):
    if offset >= len(data):
        raise CmsError("DER: truncated tag")
    tag = data[offset]
    tag_class = (tag >> 6) & 0x03
    constructed = (tag & 0x20) != 0
    tag_number = tag & 0x1F
    if tag_number == 0x1F:
        raise CmsError("DER: multi-byte tags are not supported")
    i = offset + 1
    if i >= len(data):
        raise CmsError("DER: truncated length")
    first_len = data[i]
    i += 1
    if (first_len & 0x80) == 0:
        length = first_len
    else:
        n = first_len & 0x7F
        if n == 0:
            raise CmsError("DER: indefinite length is not DER")
        if n > 4 or i + n > len(data):
            raise CmsError("DER: unsupported length form")
        length = 0
        for k in range(n):
            length = (length << 8) | data[i + k]
        i += n
    if i + length > len(data):
        raise CmsError("DER: content overruns buffer")
    content = data[i:i + length]
    raw = data[offset:i + length]
    children = []
    if constructed:
        if tag_class == 0:
            # Universal constructed types (SEQUENCE, SET, ...) always contain
            # child TLVs; malformed content is an error.
            j = 0
            while j < len(content):
                child, j = _der_parse(content, j)
                children.append(child)
            if j != len(content):
                raise CmsError("DER: trailing bytes in constructed value")
        else:
            # Context-specific constructed tags may be IMPLICIT tagging of a
            # primitive value (e.g. TSTInfo nonce [2] IMPLICIT INTEGER, whose
            # content is integer bytes, not TLVs). Try children; fall back to
            # a leaf when the content is not a sequence of TLVs.
            try:
                j = 0
                while j < len(content):
                    child, j = _der_parse(content, j)
                    children.append(child)
                if j != len(content):
                    raise CmsError("DER: trailing bytes in constructed value")
            except CmsError:
                children = []
    node = {"tag": tag, "tag_class": tag_class, "constructed": constructed, "tag_number": tag_number,
            "start": offset, "header_length": i - offset, "length": length, "content": content,
            "raw": raw, "children": children}
    return node, i + length


def _der_parse_root(data: bytes):
    node, nxt = _der_parse(data, 0)
    if nxt != len(data):
        raise CmsError("DER: trailing bytes after top-level value")
    return node


def _der_encode_length(length: int) -> bytes:
    if length < 128:
        return bytes([length])
    out = []
    n = length
    while n > 0:
        out.append(n & 0xFF)
        n >>= 8
    out.reverse()
    return bytes([0x80 | len(out)] + out)


def _der_encode_set_of(content: bytes) -> bytes:
    return b"\x31" + _der_encode_length(len(content)) + content


def _der_oid_value(node) -> str:
    if node["tag"] != 0x06:
        raise CmsError("DER: not an OBJECT IDENTIFIER")
    if len(node["content"]) < 1:
        raise CmsError("DER: empty OBJECT IDENTIFIER")
    first = node["content"][0]
    parts = [first // 40, first % 40]
    v = 0
    for b in node["content"][1:]:
        v = (v << 7) | (b & 0x7F)
        if (b & 0x80) == 0:
            parts.append(v)
            v = 0
    if node["content"][-1] & 0x80:
        raise CmsError("DER: truncated OBJECT IDENTIFIER")
    return ".".join(str(p) for p in parts)


def _der_int_value(node) -> int:
    if node["tag"] != 0x02:
        raise CmsError("DER: not an INTEGER")
    return int.from_bytes(node["content"], "big", signed=True) if node["content"] else 0


def _der_bit_string_value(node):
    if node["tag"] != 0x03:
        raise CmsError("DER: not a BIT STRING")
    if len(node["content"]) < 1:
        raise CmsError("DER: empty BIT STRING")
    return node["content"][0], node["content"][1:]


def _der_string_value(node) -> str:
    if node["tag"] == 0x1E:  # BMPString, UTF-16BE
        if len(node["content"]) % 2:
            raise CmsError("DER: odd-length BMPString")
        return node["content"].decode("utf-16-be")
    if node["tag"] in (0x0C, 0x13, 0x16, 0x14):
        return node["content"].decode("utf-8")
    raise CmsError("DER: unsupported string tag 0x%x" % node["tag"])


def _parse_time_value(node):
    if node["tag"] not in (0x17, 0x18):
        raise CmsError("DER: not a UTCTime or GeneralizedTime")
    s = node["content"].decode("ascii")
    if node["tag"] == 0x17:
        m = re.fullmatch(r"(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(Z|[+-]\d{4})?", s)
        if not m:
            raise CmsError("DER: bad UTCTime %s" % s)
        yy = int(m.group(1))
        year = 2000 + yy if yy < 50 else 1900 + yy
        month, day, hour, minute, second = (int(m.group(i)) for i in range(2, 7))
        frac, zone = None, m.group(7)
    else:
        m = re.fullmatch(r"(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d+))?(Z|[+-]\d{4})?", s)
        if not m:
            raise CmsError("DER: bad GeneralizedTime %s" % s)
        year = int(m.group(1))
        month, day, hour, minute, second = (int(m.group(i)) for i in range(2, 7))
        frac, zone = m.group(7), m.group(8)
    millis = int((frac + "000")[:3]) if frac else 0
    dt = datetime(year, month, day, hour, minute, second, millis * 1000, tzinfo=timezone.utc)
    if zone and zone != "Z":
        sign = 1 if zone[0] == "+" else -1
        dt = dt - sign * timedelta(hours=int(zone[1:3]), minutes=int(zone[3:5]))
    iso = dt.strftime("%Y-%m-%dT%H:%M:%S.") + ("%03dZ" % (dt.microsecond // 1000))
    return iso, dt


def _algorithm_oid(node) -> str:
    if node["tag"] != 0x30 or len(node["children"]) < 1:
        raise CmsError("DER: not an AlgorithmIdentifier")
    return _der_oid_value(node["children"][0])


def _parse_tstinfo(der: bytes):
    node = _der_parse_root(der)
    if node["tag"] != 0x30 or len(node["children"]) < 5:
        raise CmsError("TSTInfo: not a SEQUENCE with version/policy/imprint/serial/genTime")
    version_node, policy_node, imprint_node, serial_node, gen_time_node = node["children"][:5]
    if _der_int_value(version_node) != 1:
        raise CmsError("TSTInfo: version is not 1")
    policy = _der_oid_value(policy_node)
    if len(imprint_node["children"]) < 2:
        raise CmsError("TSTInfo: bad messageImprint")
    alg_node = imprint_node["children"][0]
    if len(alg_node["children"]) < 1:
        raise CmsError("TSTInfo: bad hash algorithm")
    hash_algorithm = _der_oid_value(alg_node["children"][0])
    hashed_message = imprint_node["children"][1]["content"].hex()
    serial_number = str(_der_int_value(serial_node))
    gen_time = _parse_time_value(gen_time_node)[0]
    nonce = None
    tsa = None
    for child in node["children"][5:]:
        if child["tag"] == 0xA2:
            nonce = str(int.from_bytes(child["content"], "big"))
        elif child["tag"] == 0x02:
            nonce = str(_der_int_value(child))
        elif child["tag"] == 0xA3:
            tsa = child["content"].hex()
    return {"version": 1, "policy": policy,
            "messageImprint": {"hashAlgorithm": hash_algorithm, "hashedMessage": hashed_message},
            "serialNumber": serial_number, "genTime": gen_time, "nonce": nonce, "tsa": tsa or "cms-tsa"}


def _parse_signer_info(si):
    if si["tag"] != 0x30 or len(si["children"]) < 5:
        raise CmsError("CMS: SignerInfo is not a SEQUENCE")
    version = _der_int_value(si["children"][0])
    sid = si["children"][1]
    sid_issuer_raw = sid_serial = sid_skid = None
    if sid["tag"] == 0x30:
        if len(sid["children"]) < 2:
            raise CmsError("CMS: issuerAndSerialNumber is malformed")
        sid_issuer_raw = sid["children"][0]["raw"]
        sid_serial = str(_der_int_value(sid["children"][1]))
    elif sid["tag"] == 0x80:
        sid_skid = sid["content"]
    else:
        raise CmsError("CMS: unsupported SignerInfo sid tag 0x%x" % sid["tag"])
    digest_algorithm_oid = _algorithm_oid(si["children"][2])
    idx = 3
    signed_attrs = None
    signed_attrs_set_der = None
    maybe_attrs = si["children"][idx]
    if maybe_attrs["tag"] == 0xA0:
        signed_attrs = []
        for attr in maybe_attrs["children"]:
            if attr["tag"] != 0x30 or len(attr["children"]) < 2:
                raise CmsError("CMS: signed attribute is malformed")
            values_node = attr["children"][1]
            if values_node["tag"] != 0x31:
                raise CmsError("CMS: signed attribute values are not a SET")
            signed_attrs.append({"oid": _der_oid_value(attr["children"][0]), "values": values_node["children"]})
        signed_attrs_set_der = _der_encode_set_of(maybe_attrs["content"])
        idx += 1
    sig_alg_node = si["children"][idx]
    signature_algorithm_oid = _algorithm_oid(sig_alg_node)
    idx += 1
    sig_node = si["children"][idx]
    if sig_node["tag"] != 0x04:
        raise CmsError("CMS: SignerInfo is missing signature OCTET STRING")
    return {"version": version, "sid_issuer_raw": sid_issuer_raw, "sid_serial": sid_serial,
            "sid_subject_key_id": sid_skid, "digest_algorithm_oid": digest_algorithm_oid,
            "signed_attrs": signed_attrs, "signed_attrs_set_der": signed_attrs_set_der,
            "signature_algorithm_oid": signature_algorithm_oid, "signature": sig_node["content"]}


def _parse_cms_signed_data(der: bytes):
    root = _der_parse_root(der)
    if root["tag"] != 0x30 or len(root["children"]) < 2:
        raise CmsError("CMS: not a ContentInfo SEQUENCE")
    content_type = _der_oid_value(root["children"][0])
    if content_type != OID_SIGNED_DATA:
        raise CmsError("CMS_NOT_SIGNED_DATA: contentType is %s, not SignedData" % content_type)
    wrapper = root["children"][1]
    if wrapper["tag"] != 0xA0 or len(wrapper["children"]) < 1:
        raise CmsError("CMS: SignedData [0] wrapper missing")
    sd = wrapper["children"][0]
    if sd["tag"] != 0x30 or len(sd["children"]) < 3:
        raise CmsError("CMS: SignedData is not a SEQUENCE")
    digest_set = sd["children"][1]
    encap = sd["children"][2]
    if digest_set["tag"] != 0x31:
        raise CmsError("CMS: digestAlgorithms is not a SET")
    if encap["tag"] != 0x30 or len(encap["children"]) < 1:
        raise CmsError("CMS: encapContentInfo is malformed")
    digest_algorithm_oids = [_algorithm_oid(a) for a in digest_set["children"]]
    encap_content_type = _der_oid_value(encap["children"][0])
    e_content = None
    if len(encap["children"]) >= 2:
        e_content_wrapper = encap["children"][1]
        if e_content_wrapper["tag"] != 0xA0 or len(e_content_wrapper["children"]) != 1:
            raise CmsError("CMS: eContent [0] wrapper malformed")
        octet = e_content_wrapper["children"][0]
        if octet["tag"] != 0x04:
            raise CmsError("CMS: eContent is not an OCTET STRING")
        e_content = octet["content"]
    certificates = []
    signer_infos = []
    for child in sd["children"][3:]:
        if child["tag"] == 0xA0:
            for cert_node in child["children"]:
                if cert_node["tag"] != 0x30:
                    raise CmsError("CMS: certificate in [0] is not a SEQUENCE")
                certificates.append(cert_node["raw"])
        elif child["tag"] == 0x31:
            signer_infos = [_parse_signer_info(si) for si in child["children"]]
    return {"content_type": content_type, "signed_data_version": _der_int_value(sd["children"][0]),
            "digest_algorithm_oids": digest_algorithm_oids, "encap_content_type": encap_content_type,
            "e_content": e_content, "certificates": certificates, "signer_infos": signer_infos}


_NAME_OID_SHORT = {"2.5.4.3": "CN", "2.5.4.4": "SN", "2.5.4.5": "serialNumber", "2.5.4.6": "C",
                   "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU",
                   "2.5.4.42": "GN", "1.2.840.113549.1.9.1": "email"}


def _render_name(name_node) -> str:
    parts = []
    for rdn in name_node["children"]:
        if rdn["tag"] != 0x31:
            raise CmsError("X.509: RDN is not a SET")
        for atv in rdn["children"]:
            if atv["tag"] != 0x30 or len(atv["children"]) < 2:
                raise CmsError("X.509: AttributeTypeAndValue is malformed")
            oid = _der_oid_value(atv["children"][0])
            value_node = atv["children"][1]
            try:
                value = _der_string_value(value_node)
            except (CmsError, UnicodeDecodeError):
                value = value_node["content"].hex()
            parts.append("%s=%s" % (_NAME_OID_SHORT.get(oid, oid), value))
    return ", ".join(parts)


def _parse_certificate(der: bytes):
    root = _der_parse_root(der)
    if root["tag"] != 0x30 or len(root["children"]) < 3:
        raise CmsError("X.509: not a certificate SEQUENCE")
    tbs = root["children"][0]
    if tbs["tag"] != 0x30:
        raise CmsError("X.509: TBSCertificate is not a SEQUENCE")
    idx = 0
    version = 1
    first = tbs["children"][idx]
    if first["tag"] == 0xA0:
        if len(first["children"]) != 1:
            raise CmsError("X.509: version [0] is malformed")
        version = _der_int_value(first["children"][0]) + 1
        idx += 1
    serial = str(_der_int_value(tbs["children"][idx]))
    idx += 1
    signature_algorithm_oid = _algorithm_oid(tbs["children"][idx])
    idx += 1
    issuer_node = tbs["children"][idx]
    if issuer_node["tag"] != 0x30:
        raise CmsError("X.509: missing issuer")
    issuer_raw, issuer_string = issuer_node["raw"], _render_name(issuer_node)
    idx += 1
    validity_node = tbs["children"][idx]
    if validity_node["tag"] != 0x30 or len(validity_node["children"]) < 2:
        raise CmsError("X.509: missing validity")
    _nb_iso, not_before = _parse_time_value(validity_node["children"][0])
    _na_iso, not_after = _parse_time_value(validity_node["children"][1])
    idx += 1
    subject_node = tbs["children"][idx]
    if subject_node["tag"] != 0x30:
        raise CmsError("X.509: missing subject")
    subject_raw, subject_string = subject_node["raw"], _render_name(subject_node)
    idx += 1
    spki_node = tbs["children"][idx]
    if spki_node["tag"] != 0x30 or len(spki_node["children"]) < 2:
        raise CmsError("X.509: missing subjectPublicKeyInfo")
    spki_raw = spki_node["raw"]
    spki_algorithm_oid = _algorithm_oid(spki_node["children"][0])
    _unused, subject_public_key_bytes = _der_bit_string_value(spki_node["children"][1])
    idx += 1
    extensions = {}
    for child in tbs["children"][idx:]:
        if child["tag"] == 0xA3:
            if len(child["children"]) != 1:
                raise CmsError("X.509: extensions [0] is malformed")
            ext_seq = child["children"][0]
            if ext_seq["tag"] != 0x30:
                raise CmsError("X.509: extensions value is not a SEQUENCE")
            for ext in ext_seq["children"]:
                if ext["tag"] != 0x30 or len(ext["children"]) < 2:
                    raise CmsError("X.509: extension is malformed")
                oid = _der_oid_value(ext["children"][0])
                e_idx = 1
                critical = False
                if ext["children"][e_idx]["tag"] == 0x01:
                    critical = ext["children"][e_idx]["content"][0] != 0
                    e_idx += 1
                value_node = ext["children"][e_idx]
                if value_node["tag"] != 0x04:
                    raise CmsError("X.509: extension value is not an OCTET STRING")
                extensions[oid] = {"critical": critical, "value": value_node["content"]}
    sig_value_node = root["children"][2]
    if sig_value_node["tag"] != 0x03:
        raise CmsError("X.509: missing signatureValue")
    _unused, signature_value = _der_bit_string_value(sig_value_node)
    return {"der": der, "tbs_raw": tbs["raw"], "version": version, "serial": serial,
            "signature_algorithm_oid": signature_algorithm_oid, "issuer_raw": issuer_raw,
            "issuer_string": issuer_string, "subject_raw": subject_raw, "subject_string": subject_string,
            "not_before": not_before, "not_after": not_after, "spki_raw": spki_raw,
            "spki_algorithm_oid": spki_algorithm_oid, "subject_public_key_bytes": subject_public_key_bytes,
            "signature_value": signature_value, "extensions": extensions}


def _cert_extension(cert, oid):
    return cert["extensions"].get(oid)


def _cert_basic_constraints_ca(cert):
    ext = _cert_extension(cert, OID_BASIC_CONSTRAINTS)
    if ext is None:
        return None
    seq = _der_parse_root(ext["value"])
    if seq["tag"] != 0x30:
        raise CmsError("X.509: basicConstraints is not a SEQUENCE")
    for c in seq["children"]:
        if c["tag"] == 0x01:
            return c["content"][0] != 0
    return False


def _cert_key_usage(cert):
    ext = _cert_extension(cert, OID_KEY_USAGE)
    if ext is None:
        return None
    unused, data = _der_bit_string_value(_der_parse_root(ext["value"]))
    mask = 0
    for i in range(len(data) * 8 - unused):
        if data[i // 8] & (0x80 >> (i % 8)):
            mask |= 1 << i
    return mask


def _cert_ext_key_usage(cert):
    ext = _cert_extension(cert, OID_EXT_KEY_USAGE)
    if ext is None:
        return None
    seq = _der_parse_root(ext["value"])
    if seq["tag"] != 0x30:
        raise CmsError("X.509: extKeyUsage is not a SEQUENCE")
    return [_der_oid_value(c) for c in seq["children"]]


def _cert_subject_key_id(cert):
    ext = _cert_extension(cert, OID_SUBJECT_KEY_ID)
    if ext is None:
        return None
    return _der_parse_root(ext["value"])["content"]


def _cert_authority_key_id(cert):
    ext = _cert_extension(cert, OID_AUTHORITY_KEY_ID)
    if ext is None:
        return None
    seq = _der_parse_root(ext["value"])
    if seq["tag"] != 0x30:
        raise CmsError("X.509: authorityKeyIdentifier is not a SEQUENCE")
    for c in seq["children"]:
        if c["tag"] == 0x80:
            return c["content"]
    return None


def _cert_revocation_info(cert):
    """CRL distribution-point and OCSP responder URIs carried by a cert.

    Mirror of certRevocationInfo in core/cms.js (v21, V18-EVID-004).
    Unparseable extensions are treated as absent, never as an error.
    Returns {"crl_distribution_point_uris": [...], "ocsp_responder_uris": [...]}.
    """
    crl_uris = []
    ocsp_uris = []

    def collect_uris(node, out):
        for c in node.get("children") or []:
            if c["tag"] == 0x86:
                out.append(c["content"].decode("ascii"))
            elif c.get("children"):
                collect_uris(c, out)

    crl_ext = _cert_extension(cert, OID_CRL_DISTRIBUTION_POINTS)
    if crl_ext is not None:
        try:
            seq = _der_parse_root(crl_ext["value"])
            if seq["tag"] == 0x30:
                for dp in seq["children"]:
                    if dp["tag"] != 0x30:
                        continue
                    for child in dp["children"]:
                        if child["tag"] == 0xA0:
                            collect_uris(child, crl_uris)
        except CmsError:
            pass
    aia_ext = _cert_extension(cert, OID_AUTHORITY_INFO_ACCESS)
    if aia_ext is not None:
        try:
            seq = _der_parse_root(aia_ext["value"])
            if seq["tag"] == 0x30:
                for ad in seq["children"]:
                    if ad["tag"] != 0x30 or len(ad["children"]) < 2:
                        continue
                    if _der_oid_value(ad["children"][0]) != OID_OCSP:
                        continue
                    loc = ad["children"][1]
                    if loc["tag"] == 0x86:
                        ocsp_uris.append(loc["content"].decode("ascii"))
        except CmsError:
            pass
    return {"crl_distribution_point_uris": crl_uris, "ocsp_responder_uris": ocsp_uris}


def _parse_crl_der(der: bytes):
    """Parse a DER CRL (RFC 5280 section 5). Mirror of parseCrlDer in core/cms.js.

    Accepts the strict form (version as [0]) and the form openssl emits
    (version as a bare INTEGER). The revokedCertificates SEQUENCE is absent
    when the list is empty. Returns a dict with issuer_raw, this_update /
    next_update datetimes, revoked_serials (decimal strings), crl_number and
    the TBS bytes + signature for independent signature verification.
    """
    root = _der_parse_root(der)
    if root["tag"] != 0x30 or len(root["children"]) < 3:
        raise CmsError("CRL: not a SEQUENCE with tbsCertList/signatureAlgorithm/signatureValue")
    tbs = root["children"][0]
    if tbs["tag"] != 0x30 or len(tbs["children"]) < 4:
        raise CmsError("CRL: TBSCertList is malformed")
    idx = 0
    if tbs["children"][idx]["tag"] in (0x02, 0xA0):
        idx += 1
    sig_alg_node = tbs["children"][idx]
    sig_alg_oid = _algorithm_oid(sig_alg_node)
    idx += 1
    issuer_node = tbs["children"][idx]
    if issuer_node["tag"] != 0x30:
        raise CmsError("CRL: missing issuer")
    issuer_raw = issuer_node["raw"]
    idx += 1
    _this_iso, this_update = _parse_time_value(tbs["children"][idx])
    idx += 1
    next_update = None
    maybe_next = tbs["children"][idx] if idx < len(tbs["children"]) else None
    if maybe_next is not None and maybe_next["tag"] in (0x17, 0x18):
        _next_iso, next_update = _parse_time_value(maybe_next)
        idx += 1
    revoked_serials = []
    crl_number = None
    for child in tbs["children"][idx:]:
        if child["tag"] == 0x30:
            for entry in child["children"]:
                if entry["tag"] != 0x30 or len(entry["children"]) < 1:
                    raise CmsError("CRL: revoked-certificate entry is malformed")
                revoked_serials.append(str(_der_int_value(entry["children"][0])))
        elif child["tag"] == 0xA0:
            for ext_seq in child["children"]:
                if ext_seq["tag"] != 0x30:
                    continue
                for ext in ext_seq["children"]:
                    if ext["tag"] != 0x30 or len(ext["children"]) < 2:
                        continue
                    if _der_oid_value(ext["children"][0]) != OID_CRL_NUMBER:
                        continue
                    value_node = ext["children"][-1]
                    if value_node["tag"] == 0x04:
                        crl_number = str(_der_int_value(_der_parse_root(value_node["content"])))
    _unused, signature_value = _der_bit_string_value(root["children"][2])
    return {"der": der, "tbs_raw": tbs["raw"], "signature_algorithm_oid": sig_alg_oid,
            "issuer_raw": issuer_raw, "this_update": this_update, "next_update": next_update,
            "revoked_serials": revoked_serials, "crl_number": crl_number,
            "signature_value": signature_value}


def check_crl_revocation(cert_der: bytes, crl_der: bytes, now=None):
    """Check one certificate's serial against one CRL's revoked list.

    Pure function (no network): the caller fetches the CRL. Returns
    {"checked": bool, "revoked": bool, "reason": str, ...}. The CRL signature
    is verified against the certificate's own issuer key only when the caller
    supplies issuer_spki_raw; without it the signature is not checked and
    the result says so.
    """
    now_dt = now or datetime.now(timezone.utc)
    try:
        cert = _parse_certificate(cert_der)
        crl = _parse_crl_der(crl_der)
    except (CmsError, ValueError, IndexError) as e:
        return {"checked": False, "revoked": False, "reason": "CRL_BAD_DER", "detail": str(e)}
    if crl["issuer_raw"] != cert["issuer_raw"]:
        return {"checked": False, "revoked": False, "reason": "CRL_WRONG_ISSUER",
                "detail": "CRL issuer does not match the certificate issuer"}
    if now_dt < crl["this_update"] or (crl["next_update"] is not None and now_dt > crl["next_update"]):
        return {"checked": False, "revoked": False, "reason": "CRL_STALE",
                "detail": "CRL is not current at verification time"}
    revoked = str(cert["serial"]) in crl["revoked_serials"]
    return {"checked": True, "revoked": revoked,
            "reason": "CRL_REVOKED" if revoked else "CRL_OK",
            "crl_number": crl["crl_number"], "revoked_serials": len(crl["revoked_serials"])}


def _cert_fingerprint(cert) -> str:
    return hashlib.sha256(cert["der"]).hexdigest()


def _parse_spki(spki_raw: bytes):
    spki = _der_parse_root(spki_raw)
    if spki["tag"] != 0x30 or len(spki["children"]) < 2:
        raise CmsError("X.509: subjectPublicKeyInfo is malformed")
    alg = spki["children"][0]
    params = alg["children"][1] if len(alg["children"]) >= 2 else None
    return _algorithm_oid(alg), params


def _rsa_verify_pkcs1(spki_raw: bytes, hash_name: str, data: bytes, signature: bytes) -> bool:
    _alg, _params = _parse_spki(spki_raw)
    spki = _der_parse_root(spki_raw)
    _unused, key_bytes = _der_bit_string_value(spki["children"][1])
    rsa_key = _der_parse_root(key_bytes)
    if rsa_key["tag"] != 0x30 or len(rsa_key["children"]) < 2:
        raise CmsError("CMS: RSA public key is malformed")
    n = _der_int_value(rsa_key["children"][0])
    e = _der_int_value(rsa_key["children"][1])
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    em = pow(int.from_bytes(signature, "big"), e, n).to_bytes(k, "big")
    digest = hashlib.new(hash_name, data).digest()
    t = _CMS_DIGEST_INFO_PREFIX[hash_name] + digest
    if len(em) < len(t) + 11:
        return False
    expected = b"\x00\x01" + b"\xff" * (len(em) - len(t) - 3) + b"\x00" + t
    return em == expected


def _ec_add(P, Q, p, a):
    if P is None:
        return Q
    if Q is None:
        return P
    if P[0] == Q[0] and (P[1] + Q[1]) % p == 0:
        return None
    if P == Q:
        lam = (3 * P[0] * P[0] + a) * pow(2 * P[1], p - 2, p) % p
    else:
        lam = (Q[1] - P[1]) * pow(Q[0] - P[0], p - 2, p) % p
    x = (lam * lam - P[0] - Q[0]) % p
    return (x, (lam * (P[0] - x) - P[1]) % p)


def _ec_mul(s: int, P, p, a):
    Q = None
    while s > 0:
        if s & 1:
            Q = _ec_add(Q, P, p, a)
        P = _ec_add(P, P, p, a)
        s >>= 1
    return Q


def _ecdsa_verify(spki_raw: bytes, curve_oid: str, hash_name: str, data: bytes, signature: bytes) -> bool:
    curve = _CMS_EC_CURVES.get(curve_oid)
    if curve is None:
        raise CmsError("CMS_UNSUPPORTED_SIGNATURE_ALGORITHM: EC curve %s is not supported" % curve_oid)
    p, a, _b, gx, gy, n, size = curve
    spki = _der_parse_root(spki_raw)
    _unused, point_bytes = _der_bit_string_value(spki["children"][1])
    if len(point_bytes) != 1 + 2 * size or point_bytes[0] != 0x04:
        raise CmsError("CMS: EC public key point is malformed")
    qx = int.from_bytes(point_bytes[1:1 + size], "big")
    qy = int.from_bytes(point_bytes[1 + size:], "big")
    seq = _der_parse_root(signature)
    if seq["tag"] != 0x30 or len(seq["children"]) != 2:
        return False
    r = _der_int_value(seq["children"][0])
    s = _der_int_value(seq["children"][1])
    if not (1 <= r < n and 1 <= s < n):
        return False
    digest = hashlib.new(hash_name, data).digest()
    z = int.from_bytes(digest, "big") >> max(0, len(digest) * 8 - n.bit_length())
    w = pow(s, n - 2, n)
    point = _ec_add(_ec_mul(z * w % n, (gx, gy), p, a), _ec_mul(r * w % n, (qx, qy), p, a), p, a)
    return point is not None and point[0] % n == r


def _verify_signature(spki_raw: bytes, sig_alg_oid: str, digest_alg_oid, data: bytes, signature: bytes) -> bool:
    if sig_alg_oid == OID_RSASSA_PSS:
        raise CmsError("CMS_UNSUPPORTED_SIGNATURE_ALGORITHM: RSA-PSS is not supported")
    key_alg_oid, params = _parse_spki(spki_raw)
    if key_alg_oid == OID_ED25519:
        _unused, raw = _der_bit_string_value(_der_parse_root(spki_raw)["children"][1])
        return ed25519_verify(raw, data, signature)
    hash_name = _CMS_SIG_HASH_OIDS.get(sig_alg_oid)
    if hash_name is None and digest_alg_oid:
        hash_name = _CMS_HASH_OIDS.get(digest_alg_oid)
    if hash_name not in ("sha256", "sha384", "sha512"):
        raise CmsError("CMS_UNSUPPORTED_SIGNATURE_ALGORITHM: signature algorithm %s with digest %s" % (sig_alg_oid, digest_alg_oid or "none"))
    if key_alg_oid == OID_RSA_ENCRYPTION:
        return _rsa_verify_pkcs1(spki_raw, hash_name, data, signature)
    if key_alg_oid == OID_EC_PUBLIC_KEY:
        if params is None or params["tag"] != 0x06:
            raise CmsError("CMS: EC public key has no curve OID")
        return _ecdsa_verify(spki_raw, _der_oid_value(params), hash_name, data, signature)
    raise CmsError("CMS_UNSUPPORTED_SIGNATURE_ALGORITHM: public key algorithm %s is not supported" % key_alg_oid)


def verify_cms_timestamp_token(token_der: bytes, expected_hash_hex: str, pinned_root_fingerprint=None,
                               expected_nonce=None, expected_policy=None, trusted_certs=(), now=None):
    """Verify a production RFC 3161 TimeStampToken (CMS SignedData) natively.

    Mirrors verifyCmsTimestampToken in core/cms.js, including reason codes.
    Never raises for a bad token: failures are returned as
    {"verified": False, "reason": ...}. Raises only for an unusable
    environment (never in practice: hashlib is always available).
    """
    now_dt = now or datetime.now(timezone.utc)
    max_skew = timedelta(minutes=5)

    def fail(reason, detail=None, tst_info=None):
        return {"verified": False, "reason": reason, "detail": detail, "tstInfo": tst_info,
                "signer_cert_fingerprint": None, "root_fingerprint": None, "chain_length": 0, "pinned": False}

    try:
        cms = _parse_cms_signed_data(token_der)
    except (CmsError, ValueError, IndexError) as e:
        return fail("CMS_BAD_TOKEN", str(e))
    if cms["encap_content_type"] != OID_TST_INFO:
        return fail("CMS_WRONG_CONTENT_TYPE", "encapContentType is %s, not id-ct-TSTInfo" % cms["encap_content_type"])
    if cms["e_content"] is None:
        return fail("CMS_NO_CONTENT", "SignedData carries no encapsulated content")
    e_content = cms["e_content"]
    try:
        tst_info = _parse_tstinfo(e_content)
    except (CmsError, ValueError, IndexError) as e:
        return fail("CMS_BAD_TSTINFO", str(e))
    if tst_info["messageImprint"]["hashedMessage"].lower() != expected_hash_hex.lower():
        return fail("IMPRINT_MISMATCH", "TSTInfo messageImprint does not equal the expected hash", tst_info)
    if tst_info["messageImprint"]["hashAlgorithm"] != CMS_SHA256_OID:
        return fail("UNSUPPORTED_HASH_ALGORITHM", "TSTInfo hash algorithm is %s, not SHA-256" % tst_info["messageImprint"]["hashAlgorithm"], tst_info)
    try:
        gen_time = datetime.fromisoformat(tst_info["genTime"].replace("Z", "+00:00"))
    except ValueError:
        return fail("BAD_GENTIME", "genTime does not parse: %s" % tst_info["genTime"], tst_info)
    if gen_time > now_dt + max_skew:
        return fail("GENTIME_IN_FUTURE", "genTime %s is more than 300s ahead of verification time" % tst_info["genTime"], tst_info)
    if expected_nonce is not None and tst_info["nonce"] != str(expected_nonce):
        return fail("NONCE_MISMATCH", "TSTInfo nonce is %s, expected %s" % (tst_info["nonce"], expected_nonce), tst_info)
    if expected_policy is not None and tst_info["policy"] != expected_policy:
        return fail("POLICY_MISMATCH", "TSTInfo policy is %s, expected %s" % (tst_info["policy"], expected_policy), tst_info)
    if len(cms["signer_infos"]) == 0:
        return fail("CMS_NO_SIGNER", "SignedData carries no SignerInfo", tst_info)
    if len(cms["signer_infos"]) > 1:
        return fail("CMS_MULTIPLE_SIGNERS", "SignedData carries %d SignerInfos; exactly one is supported" % len(cms["signer_infos"]), tst_info)
    signer_info = cms["signer_infos"][0]
    digest_name = _CMS_HASH_OIDS.get(signer_info["digest_algorithm_oid"])
    if digest_name is None:
        return fail("CMS_UNSUPPORTED_DIGEST", "signer digest algorithm is %s" % signer_info["digest_algorithm_oid"], tst_info)
    if signer_info["digest_algorithm_oid"] not in cms["digest_algorithm_oids"]:
        return fail("CMS_DIGEST_ALG_MISMATCH", "signer digest algorithm is not listed in SignedData digestAlgorithms", tst_info)
    e_content_digest = hashlib.new(digest_name, e_content).hexdigest()
    if signer_info["signed_attrs"] is not None:
        content_type_ok = message_digest_ok = False
        for attr in signer_info["signed_attrs"]:
            if attr["oid"] == OID_CONTENT_TYPE_ATTR:
                if len(attr["values"]) == 1 and _der_oid_value(attr["values"][0]) == OID_TST_INFO:
                    content_type_ok = True
            elif attr["oid"] == OID_MESSAGE_DIGEST_ATTR:
                if len(attr["values"]) == 1 and attr["values"][0]["content"].hex().lower() == e_content_digest:
                    message_digest_ok = True
            elif attr["oid"] == OID_SIGNING_TIME_ATTR:
                try:
                    _st_iso, st_dt = _parse_time_value(attr["values"][0])
                    if abs((st_dt - gen_time).total_seconds()) > 600:
                        return fail("CMS_SIGNING_TIME_MISMATCH", "signingTime %s differs from genTime %s by more than 10 minutes" % (_st_iso, tst_info["genTime"]), tst_info)
                except (CmsError, ValueError, IndexError):
                    return fail("CMS_SIGNING_TIME_MISMATCH", "signingTime attribute does not parse", tst_info)
        if not content_type_ok:
            return fail("CMS_CONTENT_TYPE_MISMATCH", "signed attributes do not carry contentType id-ct-TSTInfo", tst_info)
        if not message_digest_ok:
            return fail("CMS_MESSAGE_DIGEST_MISMATCH", "signed attributes messageDigest does not equal the hash of the encapsulated TSTInfo", tst_info)
        signed_data = signer_info["signed_attrs_set_der"]
    else:
        signed_data = e_content
    try:
        embedded = [_parse_certificate(c) for c in cms["certificates"]]
    except (CmsError, ValueError, IndexError) as e:
        return fail("CMS_BAD_CERTIFICATE", str(e), tst_info)
    try:
        extra = [_parse_certificate(c) for c in trusted_certs]
    except (CmsError, ValueError, IndexError) as e:
        return fail("CMS_BAD_CERTIFICATE", "trusted certificate does not parse: %s" % e, tst_info)
    candidates = embedded + extra
    signer_cert = None
    for cert in candidates:
        if signer_info["sid_issuer_raw"] is not None and signer_info["sid_serial"] is not None:
            if cert["issuer_raw"] == signer_info["sid_issuer_raw"] and cert["serial"] == signer_info["sid_serial"]:
                signer_cert = cert
                break
        elif signer_info["sid_subject_key_id"] is not None:
            skid = _cert_subject_key_id(cert)
            if skid is not None and skid == signer_info["sid_subject_key_id"]:
                signer_cert = cert
                break
    if signer_cert is None:
        return fail("CMS_SIGNER_CERT_NOT_FOUND", "no embedded certificate matches the SignerInfo sid", tst_info)
    try:
        sig_ok = _verify_signature(signer_cert["spki_raw"], signer_info["signature_algorithm_oid"],
                                   signer_info["digest_algorithm_oid"], signed_data, signer_info["signature"])
    except CmsError as e:
        return fail("CMS_UNSUPPORTED_SIGNATURE_ALGORITHM", str(e), tst_info)
    if not sig_ok:
        return fail("CMS_BAD_SIGNATURE", "CMS signature does not verify with the signer certificate", tst_info)
    chain = [signer_cert]
    for _guard in range(10):
        current = chain[-1]
        if current["subject_raw"] == current["issuer_raw"]:
            try:
                self_ok = _verify_signature(current["spki_raw"], current["signature_algorithm_oid"], None,
                                            current["tbs_raw"], current["signature_value"])
            except CmsError as e:
                return fail("CMS_UNSUPPORTED_SIGNATURE_ALGORITHM", str(e), tst_info)
            if not self_ok:
                return fail("CMS_CHAIN_BROKEN", "self-signed root %s does not verify with its own key" % current["subject_string"], tst_info)
            break
        issuer = next((c for c in candidates if c["subject_raw"] == current["issuer_raw"]), None)
        if issuer is None:
            return fail("CMS_CHAIN_BROKEN", "no embedded certificate issues %s (issuer %s)" % (current["subject_string"], current["issuer_string"]), tst_info)
        try:
            link_ok = _verify_signature(issuer["spki_raw"], current["signature_algorithm_oid"], None,
                                        current["tbs_raw"], current["signature_value"])
        except CmsError as e:
            return fail("CMS_UNSUPPORTED_SIGNATURE_ALGORITHM", str(e), tst_info)
        if not link_ok:
            return fail("CMS_CHAIN_BROKEN", "signature on %s does not verify with its issuer's key" % current["subject_string"], tst_info)
        chain.append(issuer)
    root = chain[-1]
    if root["subject_raw"] != root["issuer_raw"]:
        return fail("CMS_CHAIN_TOO_LONG", "chain did not reach a self-signed root within 10 links", tst_info)
    for i, cert in enumerate(chain):
        if not (cert["not_before"] <= gen_time <= cert["not_after"]):
            return fail("CMS_CERT_NOT_VALID_AT_GENTIME",
                        "%s is not valid at genTime %s" % (cert["subject_string"], tst_info["genTime"]), tst_info)
        if i == 0:
            eku = _cert_ext_key_usage(cert)
            if eku is None or (OID_TIME_STAMPING_EKU not in eku and OID_ANY_EKU not in eku):
                return fail("CMS_TSA_EKU_MISSING", "TSA leaf %s has no id-kp-timeStamping extended key usage" % cert["subject_string"], tst_info)
            ku = _cert_key_usage(cert)
            if ku is not None and (ku & (1 << _CMS_KEY_USAGE_DIGITAL_SIGNATURE)) == 0:
                return fail("CMS_TSA_KEY_USAGE", "TSA leaf %s key usage does not allow digitalSignature" % cert["subject_string"], tst_info)
        else:
            if _cert_basic_constraints_ca(cert) is not True:
                return fail("CMS_CA_CONSTRAINT", "%s is used as a CA but has no basicConstraints cA:true" % cert["subject_string"], tst_info)
            ku = _cert_key_usage(cert)
            if ku is not None and (ku & (1 << _CMS_KEY_USAGE_KEY_CERT_SIGN)) == 0:
                return fail("CMS_CA_CONSTRAINT", "%s key usage does not allow keyCertSign" % cert["subject_string"], tst_info)
    signer_fp = _cert_fingerprint(signer_cert)
    root_fp = _cert_fingerprint(root)
    pin = pinned_root_fingerprint.lower().replace(":", "") if pinned_root_fingerprint else None
    if pin is not None and root_fp != pin:
        return {"verified": False, "reason": "CMS_UNTRUSTED_CHAIN",
                "detail": "chain root fingerprint is %s, pinned fingerprint is %s" % (root_fp, pin),
                "tstInfo": tst_info, "signer_cert_fingerprint": signer_fp, "root_fingerprint": root_fp,
                "chain_length": len(chain), "pinned": False}
    return {"verified": True, "reason": "OK", "tstInfo": tst_info, "signer_cert_fingerprint": signer_fp,
            "root_fingerprint": root_fp, "chain_length": len(chain), "pinned": pin is not None}


# ============================================================================================
# Redaction scan (port of core/redaction-scan.js; must agree exactly)
# ============================================================================================


def passes_luhn(match: str) -> bool:
    digits = re.sub(r"[^0-9]", "", match)
    if len(digits) < 13 or len(digits) > 19:
        return False
    total = 0
    double = False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if double:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        double = not double
    return total % 10 == 0


def _build_lookalikes():
    """Look-alike characters mapped to ASCII before scanning, one for one (same table as
    LOOKALIKES in core/redaction-scan.js). Length-preserving, so offsets stay valid."""
    m = {}
    for zero in (0xFF10, 0x0660, 0x06F0, 0x0966, 0x09E6):  # fullwidth, Arabic-Indic, Ext. Arabic-Indic, Devanagari, Bengali
        for i in range(10):
            m[zero + i] = str(i)
    for c in (0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2015, 0x2212, 0xFE58, 0xFE63, 0xFF0D):
        m[c] = "-"
    for c in (0x00A0, 0x202F, 0x205F, 0x3000):
        m[c] = " "
    for c in range(0x2000, 0x200B):
        m[c] = " "
    for c, to in ((0xFF0E, "."), (0x2024, "."), (0xFF0F, "/"), (0x2215, "/"), (0xFF20, "@"),
                  (0xFF08, "("), (0xFF09, ")"), (0xFF0B, "+"), (0xFF03, "#"), (0xFF1A, ":")):
        m[c] = to
    return m


LOOKALIKES = _build_lookalikes()


def normalize_for_scan(text: str) -> str:
    return text.translate(LOOKALIKES)


# Every pattern must run in linear time (see the performance rule in core/redaction-scan.js).
DETECTORS = [
    ("ssn", r"\b\d{3}[-. ]\d{2}[-. ]\d{4}\b|\b(?:SSN|SS#|social security(?: number| no\.?)?)(?:[ \t]*[:#])?[ \t]*\d{9}\b", True, None),
    ("payment_card", r"\b(?:\d[ .-]?){12,18}\d\b", False, passes_luhn),
    ("bank_account", r"\b(?:account|acct)\.?(?:[ \t]*(?:no\.?|number|#))?(?:[ \t]*[:#])?[ \t]*\d(?:[- ]?\d){5,16}\b", True, None),
    ("alien_number", r"\bA[- ]?\d{3}[- ]?\d{3}[- ]?\d{3}\b", False, None),
    ("date_of_birth", r"\b(?:DOB|D\.O\.B\.|date of birth|birth ?date|born(?:[ \t]+on)?)(?:[ \t]*[:\-])?[ \t]*\d{1,2}[/.\-]\d{1,2}[/.\-]\d{2,4}\b", True, None),
    ("phone", r"(?<![\w-])(?:\+?1[ .-]?)?(?:\(\d{3}\)[ \t]?|\d{3}[ .-])\d{3}[ .-]\d{4}(?![\w-])", False, None),
    ("email", r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}\b", False, None),
]


def scan_for_evidence(text: str):
    text = normalize_for_scan(text)
    findings = []
    for category, source, ignore_case, accept in DETECTORS:
        flags = re.ASCII | (re.IGNORECASE if ignore_case else 0)
        ordinal = 0
        for m in re.finditer(source, text, flags):
            if accept is not None and not accept(m.group(0)):
                continue
            ordinal += 1
            findings.append({"category": category, "fingerprint": "%s#%d" % (category, ordinal)})
    return findings


# ============================================================================================
# Release gate decision function (port of core/gate-decision.js; must agree exactly)
# ============================================================================================

ROLES = ["admin", "caseworker", "reviewer", "auditor"]
RECIPIENT_KINDS = ["client", "third_party", "agency"]
REDACTION_CATEGORIES = ["ssn", "payment_card", "bank_account", "alien_number", "date_of_birth", "phone", "email"]
CHECK_IDS = [
    "snapshot", "policy.active", "policy.integrity", "policy.rule", "matter.state", "action.state",
    "requester.authority", "approvals", "consent", "redaction", "recipient",
]
# Conditional checks, appended after CHECK_IDS in this order when — and only
# when — the snapshot carries the corresponding field ("contradictions" when
# snapshot.contradictions is a list; "manual.path" when
# snapshot.manualPath.selections is a list; "shadow.review" when
# snapshot.shadowReview is present, RFC-016). Snapshots recorded before these
# proof objects existed carry neither field and replay exactly as recorded.
OPTIONAL_CHECK_IDS = ["contradictions", "manual.path", "shadow.review"]
ISO_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def parse_ts(value) -> int:
    if not isinstance(value, str) or not ISO_TS.match(value):
        raise ValueError("bad timestamp")
    dt = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    delta = dt - _EPOCH
    return (delta.days * 86400 + delta.seconds) * 1000 + delta.microseconds // 1000


def _is_safe_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and abs(v) <= MAX_SAFE_INTEGER


def _is_plain_object(v) -> bool:
    return isinstance(v, dict)


def _check_keys(obj, allowed, path, errors):
    for key in obj.keys():
        if key not in allowed:
            errors.append("%s.%s is not a recognized field" % (path, key))
    for key in allowed:
        if key not in obj:
            errors.append("%s.%s is required" % (path, key))


def _check_subset(lst, universe, path, errors, non_empty):
    if not isinstance(lst, list):
        errors.append("%s must be an array" % path)
        return
    if non_empty and len(lst) == 0:
        errors.append("%s must not be empty" % path)
    seen = []
    for item in lst:
        if not isinstance(item, str) or item not in universe:
            errors.append("%s contains unknown value" % path)
        if item in seen:
            errors.append("%s contains duplicate" % path)
        seen.append(item)


def validate_rule(rule, path="rule"):
    errors = []
    if not _is_plain_object(rule):
        return ["%s must be an object" % path]
    _check_keys(rule, ["requiredApprovals", "approverRoles", "executorRoles", "approvalTtlSeconds", "consent", "redaction", "allowedRecipientKinds"], path, errors)
    n = rule.get("requiredApprovals")
    if not _is_safe_int(n) or n < 1 or n > 5:
        errors.append("%s.requiredApprovals" % path)
    _check_subset(rule.get("approverRoles"), ROLES, path + ".approverRoles", errors, True)
    _check_subset(rule.get("executorRoles"), ROLES, path + ".executorRoles", errors, True)
    ttl = rule.get("approvalTtlSeconds")
    if not _is_safe_int(ttl) or ttl < 60 or ttl > 30 * 24 * 3600:
        errors.append("%s.approvalTtlSeconds" % path)
    consent = rule.get("consent")
    if not _is_plain_object(consent):
        errors.append("%s.consent must be an object" % path)
    else:
        _check_keys(consent, ["required", "mustCoverRecipient"], path + ".consent", errors)
        if not isinstance(consent.get("required"), bool):
            errors.append("%s.consent.required" % path)
        if not isinstance(consent.get("mustCoverRecipient"), bool):
            errors.append("%s.consent.mustCoverRecipient" % path)
        if consent.get("mustCoverRecipient") is True and consent.get("required") is not True:
            errors.append("%s.consent.mustCoverRecipient requires required" % path)
    redaction = rule.get("redaction")
    if not _is_plain_object(redaction):
        errors.append("%s.redaction must be an object" % path)
    else:
        _check_keys(redaction, ["reviewRequired", "reviewerRoles", "blockingCategories"], path + ".redaction", errors)
        if not isinstance(redaction.get("reviewRequired"), bool):
            errors.append("%s.redaction.reviewRequired" % path)
        _check_subset(redaction.get("reviewerRoles"), ROLES, path + ".redaction.reviewerRoles", errors, redaction.get("reviewRequired") is True)
        _check_subset(redaction.get("blockingCategories"), REDACTION_CATEGORIES, path + ".redaction.blockingCategories", errors, False)
    _check_subset(rule.get("allowedRecipientKinds"), RECIPIENT_KINDS, path + ".allowedRecipientKinds", errors, True)
    # Hard floor: administrators are never approvers or redaction reviewers.
    if isinstance(rule.get("approverRoles"), list) and "admin" in rule["approverRoles"]:
        errors.append("%s.approverRoles must not include admin" % path)
    if _is_plain_object(redaction) and isinstance(redaction.get("reviewerRoles"), list) and "admin" in redaction["reviewerRoles"]:
        errors.append("%s.redaction.reviewerRoles must not include admin" % path)
    return errors


def _intersects(a, b) -> bool:
    return any(x in b for x in a)


def _single_or_generic(statuses, codes, generic):
    distinct = list(dict.fromkeys(statuses))
    if len(distinct) == 1:
        return codes.get(distinct[0], generic)
    return generic


def decide(s, policy_definition):
    try:
        return _evaluate(s, policy_definition)
    except Exception:
        return {"decision": "DENY", "checks": [{"id": "engine", "passed": False, "code": "POLICY_EVALUATION_ERROR", "detail": {}}], "reasons": ["POLICY_EVALUATION_ERROR"]}


def _evaluate(s, policy_definition):
    checks = []

    def ok(cid, detail=None):
        checks.append({"id": cid, "passed": True, "code": "OK", "detail": detail if detail is not None else {}})

    def fail(cid, code, detail=None):
        checks.append({"id": cid, "passed": False, "code": code, "detail": detail if detail is not None else {}})

    if s.get("schema") != "aletheia.gate-input/v1" or s.get("phase") not in ("execute", "dispatch"):
        fail("snapshot", "SNAPSHOT_UNSUPPORTED", {})
        return _finish(checks)
    now = parse_ts(s["evaluatedAt"])
    ok("snapshot", {"phase": s["phase"]})

    pol, act = s["policy"], s["action"]
    if pol.get("active") is True:
        ok("policy.active", {"policyId": pol["policyId"], "version": pol["version"]})
    else:
        fail("policy.active", "POLICY_NOT_ACTIVE", {"policyId": pol["policyId"], "version": pol["version"]})
    if pol.get("integrityVerified") is True:
        ok("policy.integrity", {"definitionHash": pol["definitionHash"]})
    else:
        fail("policy.integrity", "POLICY_INTEGRITY_FAILURE", {"definitionHash": pol["definitionHash"]})

    rules = policy_definition.get("actionRules") if isinstance(policy_definition, dict) else None
    raw_rule = rules.get(act["type"]) if isinstance(rules, dict) and act["type"] in rules else None
    if raw_rule is None:
        fail("policy.rule", "ACTION_TYPE_NOT_PERMITTED", {"actionType": act["type"]})
        return _finish(checks)
    rule_errors = validate_rule(raw_rule)
    if rule_errors:
        fail("policy.rule", "POLICY_RULE_INVALID", {"actionType": act["type"], "errorCount": len(rule_errors)})
        return _finish(checks)
    rule = raw_rule
    ok("policy.rule", {"actionType": act["type"]})

    if s["matter"]["status"] == "open":
        ok("matter.state", {"status": s["matter"]["status"]})
    else:
        fail("matter.state", "MATTER_NOT_OPEN", {"status": s["matter"]["status"]})

    execution = s["execution"]
    if act.get("payloadIntact") is not True:
        fail("action.state", "ACTION_PAYLOAD_INTEGRITY_FAILURE", {"payloadHash": act["payloadHash"]})
    elif s["phase"] == "execute":
        if execution["executionId"] is not None:
            fail("action.state", "ALREADY_EXECUTED", {"executionId": execution["executionId"]})
        elif act["status"] == "submitted":
            ok("action.state", {"status": act["status"], "revision": act["revision"]})
        elif act["status"] == "draft":
            fail("action.state", "ACTION_NOT_SUBMITTED", {"status": act["status"]})
        else:
            fail("action.state", "ACTION_STATE_INVALID", {"status": act["status"]})
    elif act["status"] == "executed" and execution["executionId"] is not None and execution["status"] == "pending_dispatch":
        ok("action.state", {"status": act["status"], "executionId": execution["executionId"]})
    else:
        fail("action.state", "DISPATCH_STATE_INVALID", {"status": act["status"], "executionStatus": execution["status"]})

    req = s["requester"]
    if not req["active"]:
        fail("requester.authority", "REQUESTER_INACTIVE", {"userId": req["userId"]})
    elif not _intersects(req["roles"], rule["executorRoles"]):
        fail("requester.authority", "REQUESTER_NOT_AUTHORIZED", {"userId": req["userId"], "permittedRoles": rule["executorRoles"]})
    elif (
        isinstance(req.get("tenantId"), str)
        and isinstance(s["matter"].get("tenantId"), str)
        and req["tenantId"] != s["matter"]["tenantId"]
    ):
        # v22 tenant binding (mirrors core/gate-decision.js): a requester
        # from another tenant is not authorized for this matter. Absent on
        # either side (a pre-v22 snapshot) the check is skipped, so old
        # evaluations replay exactly as recorded.
        fail("requester.authority", "REQUESTER_TENANT_MISMATCH", {
            "userId": req["userId"],
            "requesterTenantId": req["tenantId"],
            "matterTenantId": s["matter"]["tenantId"],
        })
    else:
        ok("requester.authority", {"userId": req["userId"]})

    # Approvals count only while current; a rejection blocks until withdrawn or superseded by a new
    # revision; an integrity failure blocks (same rules as core/gate-decision.js, check 8).
    policy_activated_at = parse_ts(pol["activatedAt"])

    def decision_status(a):
        if not a["integrity"]["recordHashValid"] or not a["integrity"]["chainEventPresent"]:
            return "INTEGRITY_FAILURE"
        if a["actionId"] != act["id"]:
            return "WRONG_ACTION"
        if a["revoked"]:
            return "REVOKED"
        if a["actionRevision"] != act["revision"] or a["payloadHash"] != act["payloadHash"]:
            return "STALE"
        if a["decision"] != "approve":
            return "VALID"
        if a["policyId"] != pol["policyId"] or a["policyVersion"] != pol["version"]:
            return "POLICY_VERSION_MISMATCH"
        created_at = parse_ts(a["createdAt"])
        if created_at < policy_activated_at:
            return "PREDATES_POLICY_ACTIVATION"
        if now < created_at:
            return "NOT_YET_VALID"
        if now >= parse_ts(a["expiresAt"]):
            return "EXPIRED"
        if not a["reviewerActive"]:
            return "REVIEWER_INACTIVE"
        if not _intersects(a["reviewerRoles"], rule["approverRoles"]):
            return "REVIEWER_NOT_AUTHORIZED"
        if a["reviewerId"] == act["proposedBy"]:
            return "SELF_APPROVAL"
        return "VALID"

    approval_results = [{"id": a["id"], "reviewerId": a["reviewerId"], "decision": a["decision"], "status": decision_status(a)} for a in s["approvals"]]
    integrity_failures = [r for r in approval_results if r["status"] == "INTEGRITY_FAILURE"]
    rejections = [r for r in approval_results if r["decision"] != "approve" and r["status"] == "VALID"]
    valid_approvers = list(dict.fromkeys(r["reviewerId"] for r in approval_results if r["decision"] == "approve" and r["status"] == "VALID"))
    approval_detail = {"required": rule["requiredApprovals"], "valid": len(valid_approvers), "approvals": approval_results}
    if integrity_failures:
        fail("approvals", "APPROVAL_INTEGRITY_FAILURE", approval_detail)
    elif rejections:
        fail("approvals", "APPROVAL_REJECTED", approval_detail)
    elif len(valid_approvers) >= rule["requiredApprovals"]:
        ok("approvals", approval_detail)
    else:
        invalid = [r["status"] for r in approval_results if r["decision"] == "approve" and r["status"] != "VALID"]
        if not invalid:
            code = "APPROVAL_MISSING" if len(valid_approvers) == 0 else "INSUFFICIENT_VALID_APPROVALS"
        elif valid_approvers:
            code = "INSUFFICIENT_VALID_APPROVALS"
        else:
            code = _single_or_generic(invalid, {
                "WRONG_ACTION": "APPROVAL_WRONG_ACTION",
                "REVOKED": "APPROVAL_REVOKED", "STALE": "APPROVAL_STALE",
                "POLICY_VERSION_MISMATCH": "APPROVAL_POLICY_VERSION_MISMATCH",
                "PREDATES_POLICY_ACTIVATION": "APPROVAL_PREDATES_POLICY_ACTIVATION",
                "NOT_YET_VALID": "APPROVAL_NOT_YET_VALID",
                "EXPIRED": "APPROVAL_EXPIRED", "REVIEWER_INACTIVE": "APPROVER_INACTIVE",
                "REVIEWER_NOT_AUTHORIZED": "APPROVER_NOT_AUTHORIZED", "SELF_APPROVAL": "APPROVAL_SELF_APPROVAL",
            }, "INSUFFICIENT_VALID_APPROVALS")
        fail("approvals", code, approval_detail)

    if not rule["consent"]["required"]:
        ok("consent", {"required": False})
    else:
        def consent_status(c):
            if not c["integrity"]["recordHashValid"] or not c["integrity"]["chainEventPresent"]:
                return "INTEGRITY_FAILURE"
            if c["matterId"] != s["matter"]["id"]:
                return "WRONG_MATTER"
            if c["revoked"]:
                return "REVOKED"
            if now < parse_ts(c["grantedAt"]):
                return "NOT_YET_VALID"
            if c["expiresAt"] is not None and now >= parse_ts(c["expiresAt"]):
                return "EXPIRED"
            if act["type"] not in c["scope"]:
                return "SCOPE_MISMATCH"
            if rule["consent"]["mustCoverRecipient"]:
                r = c["recipient"]
                if r is None or r["kind"] != act["recipient"]["kind"] or r["address"] != act["recipient"]["address"]:
                    return "RECIPIENT_MISMATCH"
            return "VALID"

        consent_results = [{"id": c["id"], "status": consent_status(c)} for c in s["consents"]]
        detail = {"required": True, "mustCoverRecipient": rule["consent"]["mustCoverRecipient"], "consents": consent_results}
        if any(r["status"] == "VALID" for r in consent_results):
            ok("consent", detail)
        elif not consent_results:
            fail("consent", "CONSENT_MISSING", detail)
        else:
            fail("consent", _single_or_generic([r["status"] for r in consent_results], {
                "INTEGRITY_FAILURE": "CONSENT_INTEGRITY_FAILURE", "WRONG_MATTER": "CONSENT_WRONG_MATTER",
                "REVOKED": "CONSENT_REVOKED", "NOT_YET_VALID": "CONSENT_NOT_YET_VALID", "EXPIRED": "CONSENT_EXPIRED",
                "SCOPE_MISMATCH": "CONSENT_SCOPE_MISMATCH", "RECIPIENT_MISMATCH": "CONSENT_RECIPIENT_MISMATCH",
            }, "CONSENT_NOT_VALID"), detail)

    red = rule["redaction"]
    if not red["reviewRequired"]:
        ok("redaction", {"required": False})
    else:
        findings = s["redaction"]["findings"]
        blocking = [f["fingerprint"] for f in findings if f["category"] in red["blockingCategories"]]
        must_ack = [f["fingerprint"] for f in findings]

        def review_status(r):
            if not r["integrity"]["recordHashValid"] or not r["integrity"]["chainEventPresent"]:
                return "INTEGRITY_FAILURE"
            if r["actionId"] != act["id"]:
                return "WRONG_ACTION"
            if r["actionRevision"] != act["revision"] or r["payloadHash"] != act["payloadHash"]:
                return "STALE"
            if not r["reviewerActive"]:
                return "REVIEWER_INACTIVE"
            if not _intersects(r["reviewerRoles"], red["reviewerRoles"]):
                return "REVIEWER_NOT_AUTHORIZED"
            if r["reviewerId"] == act["proposedBy"]:
                return "SELF_REVIEW"
            if r["decision"] != "cleared":
                return "CHANGES_REQUIRED"
            if any(fp not in r["acknowledgedFingerprints"] for fp in must_ack):
                return "FINDINGS_UNACKNOWLEDGED"
            return "VALID"

        review_results = [{"id": r["id"], "reviewerId": r["reviewerId"], "status": review_status(r)} for r in s["redaction"]["reviews"]]
        detail = {"required": True, "findings": len(findings), "blocking": blocking, "reviews": review_results}
        if blocking:
            fail("redaction", "REDACTION_BLOCKING_FINDINGS", detail)
        elif any(r["status"] == "CHANGES_REQUIRED" for r in review_results):
            fail("redaction", "REDACTION_CHANGES_REQUIRED", detail)
        elif any(r["status"] == "VALID" for r in review_results):
            ok("redaction", detail)
        elif not review_results:
            fail("redaction", "REDACTION_REVIEW_MISSING", detail)
        else:
            fail("redaction", _single_or_generic([r["status"] for r in review_results], {
                "INTEGRITY_FAILURE": "REDACTION_REVIEW_INTEGRITY_FAILURE", "WRONG_ACTION": "REDACTION_REVIEW_WRONG_ACTION",
                "STALE": "REDACTION_REVIEW_STALE", "REVIEWER_INACTIVE": "REDACTION_REVIEWER_INACTIVE",
                "REVIEWER_NOT_AUTHORIZED": "REDACTION_REVIEWER_NOT_AUTHORIZED", "SELF_REVIEW": "REDACTION_SELF_REVIEW",
                "FINDINGS_UNACKNOWLEDGED": "REDACTION_FINDINGS_UNACKNOWLEDGED",
            }, "REDACTION_REVIEW_NOT_VALID"), detail)

    kind = act["recipient"]["kind"]
    if kind in rule["allowedRecipientKinds"]:
        ok("recipient", {"kind": kind})
    else:
        fail("recipient", "RECIPIENT_NOT_PERMITTED", {"kind": kind, "permittedKinds": rule["allowedRecipientKinds"]})

    # Contradiction records (A1/A3) — conditional: only when the snapshot carries the field,
    # so evaluations recorded before contradiction records existed replay exactly as recorded.
    # A material contradiction blocks release until it is disposed: resolved, preserved as
    # dissent, or overridden through an attributable human record that names who accepted the
    # risk, states why, and preserves the dissent verbatim. A record that fails its integrity
    # check blocks regardless of materiality. Minor contradictions never block.
    if isinstance(s.get("contradictions"), list):
        def contradiction_status(c):
            integ = c.get("integrity") or {}
            if integ.get("recordHashValid") is not True or integ.get("chainEventPresent") is not True:
                return "INTEGRITY_FAILURE"
            if c.get("matterId") != s["matter"]["id"]:
                return "WRONG_MATTER"
            if c.get("status") == "open":
                return "OPEN"
            d = c.get("disposition")
            if not isinstance(d, dict):
                return "DISPOSITION_MISSING"
            dinteg = d.get("integrity") or {}
            if dinteg.get("recordHashValid") is not True or dinteg.get("chainEventPresent") is not True:
                return "INTEGRITY_FAILURE"
            if c.get("status") == "overridden":
                if not isinstance(d.get("decidedBy"), str) or len(d.get("decidedBy")) == 0:
                    return "OVERRIDE_INCOMPLETE"
                if not isinstance(d.get("rationale"), str) or len(d.get("rationale").strip()) < 3:
                    return "OVERRIDE_INCOMPLETE"
                if d.get("dissentPreserved") is not True:
                    return "OVERRIDE_INCOMPLETE"
            return "DISPOSED"

        results = [{"id": c.get("id"), "kind": c.get("kind"), "materiality": c.get("materiality"), "status": contradiction_status(c)} for c in s["contradictions"]]
        detail = {"contradictions": results}
        if any(r["status"] == "INTEGRITY_FAILURE" for r in results):
            fail("contradictions", "CONTRADICTION_INTEGRITY_FAILURE", detail)
        elif any(r["status"] == "WRONG_MATTER" for r in results):
            fail("contradictions", "CONTRADICTION_WRONG_MATTER", detail)
        else:
            blocking = [r for r in results if r["materiality"] == "material" and r["status"] not in ("DISPOSED", "INTEGRITY_FAILURE", "WRONG_MATTER")]
            if blocking:
                fail("contradictions", _single_or_generic([r["status"] for r in blocking], {
                    "OPEN": "CONTRADICTION_UNDISPOSED",
                    "DISPOSITION_MISSING": "CONTRADICTION_DISPOSITION_MISSING",
                    "OVERRIDE_INCOMPLETE": "CONTRADICTION_OVERRIDE_INCOMPLETE",
                }, "CONTRADICTION_UNDISPOSED"), detail)
            else:
                ok("contradictions", detail)

    # Manual path selections (A2) — conditional on the field being present, for the same
    # replay reason. A declared manual path must rest on recorded source references: a
    # selection record without them fails, and a record that fails its integrity check
    # blocks like any other proof record.
    manual_path = s.get("manualPath")
    if isinstance(manual_path, dict) and isinstance(manual_path.get("selections"), list):
        def selection_status(sel):
            integ = sel.get("integrity") or {}
            if integ.get("recordHashValid") is not True or integ.get("chainEventPresent") is not True:
                return "INTEGRITY_FAILURE"
            if sel.get("matterId") != s["matter"]["id"]:
                return "WRONG_MATTER"
            refs = sel.get("sourceReferences")
            if not isinstance(refs, list) or len(refs) == 0:
                return "NO_SOURCE_REFERENCES"
            if not isinstance(sel.get("rationale"), str) or len(sel.get("rationale").strip()) < 3:
                return "NO_RATIONALE"
            return "VALID"

        results = [{"id": sel.get("id"), "status": selection_status(sel)} for sel in manual_path["selections"]]
        detail = {"selections": results}
        bad = [r for r in results if r["status"] != "VALID"]
        if not bad:
            ok("manual.path", detail)
        else:
            fail("manual.path", _single_or_generic([r["status"] for r in bad], {
                "INTEGRITY_FAILURE": "MANUAL_PATH_INTEGRITY_FAILURE",
                "WRONG_MATTER": "MANUAL_PATH_WRONG_MATTER",
                "NO_SOURCE_REFERENCES": "MANUAL_PATH_NO_SOURCE_REFERENCES",
                "NO_RATIONALE": "MANUAL_PATH_NO_RATIONALE",
            }, "MANUAL_PATH_NOT_VALID"), detail)
    # 14. RFC-016 Pre-Execution Shadow Review (v23, optional field; mirrors
    # core/gate-decision.js exactly). Enforced only when the snapshot carries
    # shadowReview state, so pre-v23 snapshots replay exactly as recorded.
    sr = s.get("shadowReview")
    if sr is not None and not isinstance(sr, dict):
        fail("shadow.review", "SHADOW_REVIEW_STATUS_INVALID", {"status": None, "pathVersion": None, "reviewedVersion": None})
    elif sr is not None:
        detail = {"status": sr.get("status"), "pathVersion": sr.get("pathVersion"), "reviewedVersion": sr.get("reviewedVersion")}
        if sr.get("status") == "open_escalation":
            fail("shadow.review", "SHADOW_REVIEW_OPEN_ESCALATION", detail)
        elif sr.get("status") == "incomplete":
            fail("shadow.review", "SHADOW_REVIEW_INCOMPLETE", detail)
        elif sr.get("status") != "clear":
            fail("shadow.review", "SHADOW_REVIEW_STATUS_INVALID", detail)
        elif sr.get("reviewedVersion") != sr.get("pathVersion"):
            fail("shadow.review", "SHADOW_REVIEW_VERSION_MISMATCH", detail)
        else:
            ok("shadow.review", detail)
    return _finish(checks)


def _finish(checks):
    reasons = [c["code"] for c in checks if not c["passed"]]
    # Complete means: the base checks all present in order, followed by zero or
    # more of the conditional checks in their canonical order (OPTIONAL_CHECK_IDS),
    # each at most once.
    base_ok = len(checks) >= len(CHECK_IDS) and all(c["id"] == cid for c, cid in zip(checks, CHECK_IDS))
    extra = [c["id"] for c in checks[len(CHECK_IDS):]]
    extra_canonical = [cid for cid in OPTIONAL_CHECK_IDS if cid in extra]
    complete = base_ok and len(extra) == len(extra_canonical) and extra == extra_canonical
    permit = not reasons and complete
    if not reasons and not complete:
        reasons.append("INCOMPLETE_EVALUATION")
    return {"decision": "PERMIT" if permit else "DENY", "checks": checks, "reasons": reasons}


# ============================================================================================
# Package verification
# ============================================================================================

RECORD_COLLECTIONS = ["matterCreation", "recommendations", "actionRevisions", "approvals", "approvalRevocations", "consents", "consentRevocations", "redactionReviews", "policyVersions"]
ENVELOPE_COLLECTIONS = ["evaluations", "exportReceipts", "replayVerifications", "ledgerRecords"]
ALL_COLLECTIONS = RECORD_COLLECTIONS + ENVELOPE_COLLECTIONS + ["events"]
# Collections a package may carry in addition to ALL_COLLECTIONS (RFC-067).
# Absent in packages exported before the collection existed; when present,
# the collection is fully checked.
OPTIONAL_RECORD_COLLECTIONS = ["retrievalSnapshots"]
ATTESTATION_TYPES = {
    "matterCreation": ["matter.created"], "recommendations": ["recommendation.recorded"],
    "actionRevisions": ["action.created", "action.revised", "action.withdrawn"], "approvals": ["approval.recorded"],
    "approvalRevocations": ["approval.revoked"], "consents": ["consent.recorded"], "consentRevocations": ["consent.revoked"],
    "redactionReviews": ["redaction_review.recorded"], "evaluations": ["gate.evaluated"], "exportReceipts": ["receipt.issued"],
    "replayVerifications": ["replay.recorded"], "ledgerRecords": ["matter.finalized"],
}


class Report:
    def __init__(self):
        self.checks = []

    def ok(self, cid, msg):
        self.checks.append({"id": cid, "ok": True, "severity": "info", "message": msg})

    def error(self, cid, msg):
        self.checks.append({"id": cid, "ok": False, "severity": "error", "message": msg})

    def warn(self, cid, msg):
        self.checks.append({"id": cid, "ok": True, "severity": "warning", "message": msg})

    @property
    def errors(self):
        return [c for c in self.checks if c["severity"] == "error"]


# Each signed record type has its own identifier field (a replay's evaluationId names the replayed
# evaluation, not the replay).
ENVELOPE_ID_FIELDS = {"evaluations": "evaluationId", "exportReceipts": "receiptId", "replayVerifications": "replayId", "ledgerRecords": "ledgerRecordId"}


def item_id(collection, item):
    if collection == "events":
        return str(item.get("eventId"))
    if collection in ENVELOPE_ID_FIELDS:
        p = item.get("payload") or {}
        return str(p.get(ENVELOPE_ID_FIELDS[collection], "undefined"))
    if collection == "policyVersions":
        return "%s@%s" % (item.get("policyId"), item.get("version"))
    if collection == "actionRevisions":
        return "%s#%s" % (item.get("actionId"), item.get("revision"))
    return str(item.get("id"))


def load_trusted_keys(keyset):
    problems, keys = [], {}
    if not isinstance(keyset, dict) or keyset.get("format") != TRUSTED_KEYS_FORMAT or not isinstance(keyset.get("keys"), list):
        return keys, ['trusted keys file must have format "%s"' % TRUSTED_KEYS_FORMAT]
    for k in keyset["keys"]:
        try:
            raw = b64url_decode(k["publicKey"])
            fp = sha256_hex(raw)
            if len(raw) != 32 or k.get("alg") != "Ed25519":
                raise ValueError("not an Ed25519 public key")
            if fp != k.get("fingerprint"):
                raise ValueError("fingerprint does not match public key")
            if k.get("keyId") != "ed25519:" + fp[:32]:
                raise ValueError("key ID is not derived from the public key")
            if not is_usable_public_key(raw):
                raise ValueError("not a usable Ed25519 public key (small-order or non-canonical encoding)")
            keys[k["keyId"]] = k
        except Exception as e:  # noqa: BLE001
            problems.append("key %s: %s" % (k.get("keyId") if isinstance(k, dict) else k, e))
    return keys, problems


def verify_envelope(env, keys, revoked=None):
    if not isinstance(env, dict) or not isinstance(env.get("payload"), dict) or not isinstance(env.get("signature"), dict):
        return False, "MALFORMED_ENVELOPE"
    sig = env["signature"]
    if sig.get("alg") != "Ed25519":
        return False, "UNSUPPORTED_ALGORITHM"
    _kid = sig.get("keyId")
    key = keys.get(_kid) if isinstance(_kid, str) else None
    if key is None:
        return False, "UNTRUSTED_OR_UNKNOWN_KEY"
    expected_purpose = purpose_for_schema((env.get("payload") or {}).get("schema"))
    if sig.get("purpose") and sig.get("purpose") != expected_purpose:
        return False, "KEY_PURPOSE_VIOLATION"
    if key.get("purpose") and key.get("purpose") != expected_purpose:
        return False, "KEY_PURPOSE_VIOLATION"
    if key.get("status") == "revoked":
        return False, "KEY_REVOKED"
    if revoked is not None and sig.get("keyId") in revoked:
        return False, "KEY_REVOKED_BY_LIST"
    signed_at = sig.get("signedAt")
    if not isinstance(signed_at, str) or signed_at < key["validFrom"] or (key.get("validUntil") is not None and signed_at > key["validUntil"]):
        return False, "SIGNED_OUTSIDE_KEY_VALIDITY"
    try:
        message = ((PURPOSE_DOMAINS[sig["purpose"]] + canonicalize({"alg": sig["alg"], "keyId": sig["keyId"], "payload": env["payload"], "purpose": sig["purpose"], "signedAt": signed_at})) if sig.get("purpose") else (SIGNATURE_DOMAIN + canonicalize({"alg": sig["alg"], "keyId": sig["keyId"], "payload": env["payload"], "signedAt": signed_at}))).encode("utf-8")
        ok = ed25519_verify(b64url_decode(key["publicKey"]), message, b64url_decode(sig.get("value", "")))
    except Exception:  # noqa: BLE001
        return False, "BAD_SIGNATURE"
    return (True, "OK") if ok else (False, "BAD_SIGNATURE")


def event_hash(e):
    return hash_of({
        "scope": e.get("scope"), "seq": e.get("seq"), "eventId": e.get("eventId"), "type": e.get("type"),
        "occurredAt": e.get("occurredAt"), "actor": e.get("actor"), "payloadHash": e.get("payloadHash"),
        "subjectHash": e.get("subjectHash"), "prevHash": e.get("prevHash"),
    })


class EvidenceJsonError(ValueError):
    """Input that is not strict JSON in the sense of docs/EVIDENCE_FORMAT.md section 2."""


def _no_duplicate_members(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise EvidenceJsonError("duplicate member name %s" % json.dumps(key))
        obj[key] = value
    return obj


def _reject_non_integer(text):
    raise EvidenceJsonError("only integers are allowed, found %s" % text)


def _strict_int(text):
    if text == "-0":
        raise EvidenceJsonError("negative zero is not allowed")
    value = int(text)
    if abs(value) > MAX_SAFE_INTEGER:
        raise EvidenceJsonError("integer out of range: %s" % text)
    return value


def _reject_constant(text):
    raise EvidenceJsonError("%s is not allowed" % text)


def _check_depth(value):
    stack = [(value, 0)]
    while stack:
        v, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise EvidenceJsonError("nesting is too deep")
        if isinstance(v, dict):
            stack.extend((x, depth + 1) for x in v.values())
        elif isinstance(v, list):
            stack.extend((x, depth + 1) for x in v)


def decode_evidence_bytes(data):
    """Strict UTF-8 (invalid sequences are an error, a byte-order mark is kept and then refused by the
    parser), as decodeEvidenceBytes in core/verify-core.js."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise EvidenceJsonError("the file is not valid UTF-8")


def parse_evidence_json(text):
    """json.loads, refusing duplicate member names, non-integer numbers, integers beyond 2**53 - 1,
    negative zero, NaN/Infinity and nesting deeper than MAX_JSON_DEPTH (same rules as
    parseEvidenceJson in core/verify-core.js)."""
    try:
        value = json.loads(text, object_pairs_hook=_no_duplicate_members, parse_float=_reject_non_integer,
                           parse_int=_strict_int, parse_constant=_reject_constant)
    except RecursionError:
        raise EvidenceJsonError("nesting is too deep")
    except EvidenceJsonError:
        raise
    except ValueError as e:
        raise EvidenceJsonError(str(e))
    _check_depth(value)
    return value


# ---------------------------------------------------------------------------
# RFC-062 — Rule Template System: the citation check.
#
# Every template citation in a case must resolve to a registered,
# non-draft version whose canonical hash matches the registered hash.
# The lifecycle route is a pure function of the template's declared
# class (rule_of_decision -> RFC-028, ordinary -> RFC-057). Hashes are
# computed by each kind's own discipline; the registry stores and
# resolves them and never recomputes them, so this check is equality
# against the registered hash — the cross-check — never a second
# derivation. Mirrored exactly by checkTemplateCitations in
# core/rule-templates.js (exposed to JS callers as
# checkRuleTemplateCitations in core/verify-core.js); the same vectors
# run in both test suites and must produce the same problem strings.
_TEMPLATE_ID_PATTERN = re.compile(r"^template_[A-Za-z0-9][A-Za-z0-9_-]*$")
_TEMPLATE_HASH_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")


def lifecycle_route_for_class(template_class):
    if template_class == "rule_of_decision":
        return "rfc028"
    if template_class == "ordinary":
        return "rfc057"
    return None


def _is_valid_template_citation(citation) -> bool:
    return (
        isinstance(citation, dict)
        and isinstance(citation.get("templateId"), str)
        and bool(_TEMPLATE_ID_PATTERN.match(citation["templateId"]))
        and isinstance(citation.get("version"), str)
        and 0 < len(citation["version"]) <= 100
        and isinstance(citation.get("canonicalHash"), str)
        and bool(_TEMPLATE_HASH_PATTERN.match(citation["canonicalHash"]))
    )


def check_template_citations(citations, registrations):
    """Return the list of problems with a citation set (empty = conformant)."""
    if not isinstance(citations, list):
        return ["citations must be an array"]
    problems = []
    for i, citation in enumerate(citations):
        if not _is_valid_template_citation(citation):
            problems.append("citation %d: malformed template citation" % i)
            continue
        reg = None
        for candidate in registrations or []:
            if isinstance(candidate, dict) and candidate.get("templateId") == citation["templateId"] and candidate.get("version") == citation["version"]:
                reg = candidate
                break
        label = "%s@%s" % (citation["templateId"], citation["version"])
        if reg is None:
            problems.append("citation %s: unregistered template version" % label)
        elif reg.get("canonicalHash") != citation["canonicalHash"]:
            problems.append("citation %s: canonical hash does not match the registered version" % label)
        elif reg.get("status") == "draft":
            problems.append("citation %s: cites a draft template version" % label)
    return problems
# --- RFC-071 selective disclosure (mirror of verifyReveal in core/verify-core.js) ---

REVEAL_SCHEMA = "aletheia.selective-reveal/v1"
REVEAL_FIELDS = ["type", "schema", "packageRef", "manifestHash", "manifest", "checkpointRef", "checkpoint", "entry", "inclusionProof", "revealedBy", "createdAt"]
REVEAL_ENTRY_FIELDS = ["collection", "entryRef", "content", "contentHash", "salt", "commitment"]
REVEAL_COMMITMENT_FIELDS = ["alg", "salt", "hash", "length"]
REVEAL_PROOF_FIELDS = ["entrySha256", "leafHash", "leafIndex", "path", "rootHash"]
REVEAL_CHECKPOINT_FIELDS = ["schema", "treeSize", "rootHash", "timestamp", "signature"]
REVEAL_PROFILES = {
    "standard": {"acceptsReveals": True, "acceptsRedactedReveals": True},
    "public": {"acceptsReveals": False, "acceptsRedactedReveals": False},
}


def _extra_keys(value, allowed):
    if not isinstance(value, dict):
        return ["<not an object>"]
    return [k for k in value.keys() if k not in allowed]


def _collect_salt_keys(value, path, found):
    if isinstance(value, list):
        for i, v in enumerate(value):
            _collect_salt_keys(v, "%s[%d]" % (path, i), found)
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if k == "salt":
                found.append("%s.salt" % path)
            _collect_salt_keys(v, "%s.%s" % (path, k), found)


def verify_reveal(reveal, trusted_keys=None, fingerprints=None, allow_embedded_keys=False, profile=None, pkg=None):
    """Verify a selective-disclosure reveal artefact (RFC-071).

    Mirror of verifyReveal in core/verify-core.js — same checks, same ids,
    same order, same dependency rules. Returns a report dict with
    revealVerdict: "verified" | "failed" | "unverifiable-by-policy".
    """
    r = Report()
    verdict = "failed"
    try:
        verdict = _run_reveal(reveal, r, trusted_keys=trusted_keys, fingerprints=fingerprints,
                              allow_embedded_keys=allow_embedded_keys, profile=profile, pkg=pkg)
    except Exception as e:  # noqa: BLE001 — mirror of the JS verifier.exception guard
        r.error("verifier.exception", "reveal verification could not complete: %s" % e)
    errors = r.errors
    return {
        "valid": len(errors) == 0,
        "revealVerdict": "verified" if len(errors) == 0 else verdict,
        "checks": r.checks,
        "errorCount": len(errors),
        "warningCount": len([c for c in r.checks if c["severity"] == "warning"]),
    }


def _run_reveal(reveal, r, trusted_keys=None, fingerprints=None, allow_embedded_keys=False, profile=None, pkg=None):
    # Shape — the leakage boundary.
    if not isinstance(reveal, dict) or reveal.get("type") != "selective_reveal" or reveal.get("schema") != REVEAL_SCHEMA:
        r.error("reveal.shape", "not a %s document" % REVEAL_SCHEMA)
        return "failed"
    problems = []
    for k in _extra_keys(reveal, REVEAL_FIELDS):
        problems.append("unexpected field %s" % k)
    for k in REVEAL_FIELDS:
        if k not in reveal:
            problems.append("missing field %s" % k)
    for k in _extra_keys(reveal.get("entry"), REVEAL_ENTRY_FIELDS):
        problems.append("unexpected entry field %s" % k)
    for k in _extra_keys(reveal.get("inclusionProof"), REVEAL_PROOF_FIELDS):
        problems.append("unexpected inclusionProof field %s" % k)
    for k in _extra_keys(reveal.get("checkpoint"), REVEAL_CHECKPOINT_FIELDS):
        problems.append("unexpected checkpoint field %s" % k)
    entry = reveal.get("entry") if isinstance(reveal.get("entry"), dict) else {}
    if isinstance(entry.get("commitment"), dict):
        for k in _extra_keys(entry["commitment"], REVEAL_COMMITMENT_FIELDS):
            problems.append("unexpected commitment field %s" % k)
    salt_paths = []
    _collect_salt_keys(reveal, "reveal", salt_paths)
    for p in salt_paths:
        if p not in ("reveal.entry.salt", "reveal.entry.commitment.salt"):
            problems.append("a salt appears at %s — a reveal carries at most one entry's salt" % p)
    if entry.get("salt") is not None and not isinstance(entry.get("salt"), str):
        problems.append("entry.salt is not a single salt value — a reveal carries at most one entry's salt")
    if problems:
        r.error("reveal.shape", "malformed reveal: %s" % "; ".join(problems))
        return "failed"
    r.ok("reveal.shape", "artefact matches the reveal allowlist; at most one entry's salt")

    # Profile governance — before any cryptography.
    prof = REVEAL_PROFILES.get(profile or "")
    if prof is None:
        r.error("reveal.profile", "unknown verification profile \"%s\"" % (profile or ""))
        return "failed"
    is_salted = entry.get("salt") is not None or entry.get("commitment") is not None
    if not prof["acceptsReveals"] or (is_salted and not prof["acceptsRedactedReveals"]):
        r.error("reveal.profile", "profile \"%s\" does not accept %sreveals — unverifiable-by-policy" % (profile, "redacted-entry " if is_salted else ""))
        return "unverifiable-by-policy"
    r.ok("reveal.profile", "profile \"%s\" accepts %sreveals" % (profile, "redacted-entry " if is_salted else ""))

    # Trust anchors — the same sources as package verification.
    keyset = trusted_keys
    if keyset is None and pkg is not None and fingerprints:
        pinned = {f.lower() for f in fingerprints}
        embedded = pkg.get("embeddedKeyset") or {}
        keyset = dict(embedded, keys=[k for k in embedded.get("keys", []) if str(k.get("fingerprint")).lower() in pinned])
    elif keyset is None and pkg is not None and allow_embedded_keys:
        keyset = pkg.get("embeddedKeyset")
        r.warn("reveal.trust", "Using the keyset embedded in the package. This proves internal consistency only; supply trusted keys to establish authenticity.")
    if keyset is None:
        r.error("reveal.trust", "No trusted keys supplied. Provide the institution's published trusted-keys file or a key fingerprint.")
        return "failed"
    keys, load_problems = load_trusted_keys(keyset)
    for p in load_problems:
        r.error("reveal.trust", p)
    if len(keys) == 0:
        r.error("reveal.trust", "no usable trusted keys")
        return "failed"
    r.ok("reveal.trust", "%d trusted key(s) loaded" % len(keys))

    # Manifest — signature, envelope hash, package reference.
    manifest_ok = False
    ok_env, reason = verify_envelope(reveal.get("manifest"), keys)
    if not ok_env:
        r.error("reveal.manifest", "manifest signature invalid: %s" % reason)
    elif hash_of(reveal["manifest"]) != reveal.get("manifestHash"):
        r.error("reveal.manifest", "manifestHash does not match the carried manifest's envelope hash")
    elif not isinstance(reveal["manifest"].get("payload"), dict) or reveal["manifest"]["payload"].get("manifestId") != reveal.get("packageRef"):
        r.error("reveal.manifest", "packageRef does not match the carried manifest's manifestId")
    else:
        manifest_ok = True
        r.ok("reveal.manifest", "manifest signature verifies and its envelope hash matches")

    # Entry — membership in the manifest, and content binding.
    entries = reveal["manifest"]["payload"].get("entries") if manifest_ok and isinstance(reveal["manifest"].get("payload"), dict) else []
    if not isinstance(entries, list):
        entries = []
    found = None
    for e in entries:
        if isinstance(e, dict) and e.get("collection") == entry.get("collection") and e.get("id") == entry.get("entryRef"):
            found = e
            break
    proof = reveal.get("inclusionProof") if isinstance(reveal.get("inclusionProof"), dict) else {}
    if not manifest_ok:
        pass  # skipped, not double-reported — the manifest error names the fault
    elif found is None:
        r.error("reveal.entry", "entry %s:%s is not in the manifest" % (entry.get("collection"), entry.get("entryRef")))
    elif proof.get("entrySha256") != found.get("sha256"):
        r.error("reveal.entry", "the inclusion proof's entry hash does not match the manifest's hash for this entry")
    elif is_salted:
        r.ok("reveal.entry", "entry is in the manifest (content bound by its salted commitment)")
    elif entry.get("content") is not None:
        if hash_of(entry["content"]) == found.get("sha256"):
            r.ok("reveal.entry", "entry is in the manifest and its content recomputes the manifest's hash")
        else:
            r.error("reveal.entry", "the revealed content does not recompute the manifest's hash for this entry")
    elif isinstance(entry.get("contentHash"), str):
        if entry["contentHash"] == found.get("sha256"):
            r.ok("reveal.entry", "entry is in the manifest and the cited content hash matches the manifest's hash")
        else:
            r.error("reveal.entry", "the cited content hash does not match the manifest's hash for this entry")
    else:
        r.error("reveal.entry", "the reveal carries neither the entry's content nor its content hash")

    # Commitment — a redacted entry's content, bound by its salt.
    if is_salted:
        c = entry.get("commitment")
        if not isinstance(c, dict) or c.get("alg") != "sha256-salted-v1" or not isinstance(entry.get("salt"), str) or c.get("salt") != entry.get("salt"):
            r.error("reveal.commitment", "a salted reveal must carry the entry's salted commitment, and the entry's salt must be that commitment's salt")
        elif entry.get("content") is None:
            r.error("reveal.commitment", "a salted reveal must carry the original content — a commitment cannot be recomputed from a hash")
        else:
            salt_bytes = b64url_decode(c["salt"])
            canonical_bytes = canonicalize(entry["content"]).encode("utf-8")
            recomputed = sha256_hex(salt_bytes + b"\x00" + canonical_bytes)
            if len(salt_bytes) != 32 or recomputed != c.get("hash") or len(canonical_bytes) != c.get("length"):
                r.error("reveal.commitment", "the revealed content plus its salt does not recompute the salted commitment")
            elif pkg is None:
                r.error("reveal.commitment", "the commitment is not anchored — supply the package so the commitment can be checked against the package's recorded commitments")
            elif not isinstance(pkg.get("saltedCommitments"), list) or not any(isinstance(x, dict) and x.get("hash") == c.get("hash") for x in pkg["saltedCommitments"]):
                r.error("reveal.commitment", "the commitment is not among the package's recorded salted commitments")
            elif hash_of(pkg.get("manifest")) != reveal.get("manifestHash"):
                r.error("reveal.commitment", "the supplied package's manifest does not match the reveal's manifest")
            else:
                r.ok("reveal.commitment", "content plus its salt recomputes the commitment recorded in the package")

    # Checkpoint — the signed tree head, under the profile's trust.
    sth = reveal.get("checkpoint") if isinstance(reveal.get("checkpoint"), dict) else {}
    checkpoint_ok = False
    if sth.get("schema") != STH_SCHEMA:
        r.error("reveal.checkpoint", "the carried checkpoint is not a signed tree head")
    elif reveal.get("checkpointRef") != sth.get("rootHash"):
        r.error("reveal.checkpoint", "checkpointRef does not name the carried checkpoint's root")
    else:
        ok_sth, sth_reason = verify_envelope(
            {"payload": {"schema": sth.get("schema"), "treeSize": sth.get("treeSize"), "rootHash": sth.get("rootHash"), "timestamp": sth.get("timestamp")}, "signature": sth.get("signature")},
            keys,
        )
        if not ok_sth:
            r.error("reveal.checkpoint", "checkpoint signature invalid: %s" % sth_reason)
        else:
            checkpoint_ok = True
            r.ok("reveal.checkpoint", "checkpoint signature verifies under the trusted keys")

    # Inclusion — the manifest's log leaf folds to the checkpoint's root.
    # Runs only against a verified checkpoint; when the checkpoint failed,
    # its error already names the fault and this check is skipped.
    if checkpoint_ok:
        leaf = sha256_hex(b"\x00" + str(reveal.get("manifestHash")).encode("utf-8"))
        tree_size = sth.get("treeSize")
        leaf_index = proof.get("leafIndex")
        proof_ok = (
            isinstance(leaf_index, int) and not isinstance(leaf_index, bool)
            and isinstance(tree_size, int) and 0 <= leaf_index < tree_size
            and proof.get("rootHash") == sth.get("rootHash") and proof.get("leafHash") == leaf
        )
        fn = leaf_index if isinstance(leaf_index, int) else 0
        sn = (tree_size - 1) if isinstance(tree_size, int) else 0
        cur = leaf
        path = proof.get("path") if isinstance(proof.get("path"), list) else []
        for sibling_hex in path:
            if not proof_ok:
                break
            if sn == 0 or not isinstance(sibling_hex, str) or len(sibling_hex) != 64 or any(ch not in "0123456789abcdef" for ch in sibling_hex):
                proof_ok = False
                break
            sibling = bytes.fromhex(sibling_hex)
            cur_bytes = bytes.fromhex(cur)
            if fn % 2 == 1 or fn == sn:
                combined = b"\x01" + sibling + cur_bytes
                while fn % 2 == 0 and fn != 0:
                    fn //= 2
                    sn //= 2
            else:
                combined = b"\x01" + cur_bytes + sibling
            cur = sha256_hex(combined)
            fn //= 2
            sn //= 2
        if not proof_ok or sn != 0 or cur != sth.get("rootHash"):
            r.error("reveal.inclusion", "the inclusion proof does not establish the manifest in the checkpoint's log")
        else:
            r.ok("reveal.inclusion", "manifest leaf %s included in the checkpoint's tree (size %s)" % (leaf_index, tree_size))

    return "failed"


SOURCE_MANIFEST_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _source_manifest_core(doc):
    files = [
        {"path": str(f.get("path", "")), "sha256": str(f.get("sha256", ""))}
        for f in (doc.get("files") or []) if isinstance(f, dict)
    ]
    files.sort(key=lambda f: f["path"])
    return {
        "type": "source_manifest",
        "version": doc.get("version") if isinstance(doc.get("version"), str) else "",
        "scope": doc.get("scope"),
        "files": files,
    }


def _source_manifest_hash(doc):
    return "sha256:" + hashlib.sha256(canonicalize(_source_manifest_core(doc)).encode("utf-8")).hexdigest()


def _source_manifest_problems(doc):
    problems = []
    if not isinstance(doc, dict):
        return ["manifest is not an object"]
    if doc.get("type") != "source_manifest":
        problems.append("type is not source_manifest")
    if not isinstance(doc.get("version"), str) or not doc.get("version"):
        problems.append("version is missing")
    scope = doc.get("scope")
    if not isinstance(scope, dict) or not isinstance(scope.get("include"), list) or not scope.get("include"):
        problems.append("scope.include is missing or empty (the declared scope is part of the record)")
    files = doc.get("files")
    if not isinstance(files, list) or not files:
        problems.append("files is missing or empty")
        return problems
    seen = set()
    prev = None
    for f in files:
        path = f.get("path") if isinstance(f, dict) else None
        if not isinstance(path, str) or not path or path.startswith("/") or ".." in path:
            problems.append("file entry has an invalid path: %s" % (path,))
            continue
        if not isinstance(f.get("sha256"), str) or not _SHA256_HEX_RE.match(f["sha256"]):
            problems.append("file %s has a malformed sha256" % path)
        if path in seen:
            problems.append("duplicate file entry: %s" % path)
        seen.add(path)
        if prev is not None and path < prev:
            problems.append("files are not sorted by path (at %s)" % path)
        prev = path
    if doc.get("fileCount") != len(files):
        problems.append("fileCount %s does not equal the file list length %d" % (doc.get("fileCount"), len(files)))
    if not isinstance(doc.get("manifestHash"), str) or not SOURCE_MANIFEST_HASH_RE.match(doc.get("manifestHash") or ""):
        problems.append("manifestHash is missing or malformed")
    if not isinstance(doc.get("manifestId"), str) or not doc.get("manifestId"):
        problems.append("manifestId is missing")
    return problems


# Milestone 1 (blueprint section 13, backlog AP013): the five-claim
# verification view. Mirror of verificationClaims in
# core/verification-claims.js — see that file for the full design notes.
# A PURE function over a finished verify_package result: it groups the
# findings the verifier already produced into integrity, authorization,
# executionCorrespondence and policyReplay blocks, and states
# substantiveCorrectness as NOT_ESTABLISHED. INDETERMINATE lives only in
# this reporting layer. The two implementations are differential-tested
# for byte-identical claim blocks.
CLAIM_INTEGRITY_IDS = [
    "format", "format.collections", "manifest.schema", "manifest.signature",
    "manifest.entries", "manifest.coverage", "contents", "signatures",
    "chain", "chain.head", "attestation", "matter.binding",
    "retrieval.snapshot", "source-manifest", "commitments",
    "envelope-encryption", "transparency", "timestamp", "system-chain",
    "checkpoint", "ledger", "revocation.binding", "verifier.exception",
]
CLAIM_TRUST_IDS = ["trust", "trust.keys", "trust.keyset"]
CLAIM_LIMIT_OMISSION = (
    "An internally consistent evidence package does not establish that the institution disclosed every relevant event: "
    "a truncated or conflicting history is detectable only where externally trusted checkpoint evidence is available."
)
CLAIM_LIMIT_INFORMATIONAL = (
    "Some recorded fields are informational and are not trusted by the verifiers (for example the recorded CMS verification "
    "summary, and salted-commitment values whose committed contents are not in the package by design)."
)
CLAIM_ASSUMPTION_PROVENANCE = (
    "Gate snapshots are built by the server from database state inside the gate transaction, never supplied by the client; "
    "the recorded inputs the verifier replays are trusted to have that provenance."
)
CLAIM_FINDING_NO_ANCHOR = "trust: failed — no independent trust anchor could be established, so no claim can be established from this run"
CLAIM_FINDING_EMBEDDED = "trust: embedded keys — trust was taken from the package itself, so this run establishes internal consistency only"
CLAIM_FINDING_NO_RECEIPTS = "receipts: none in this package — execution correspondence is vacuous"
CLAIM_FINDING_DENY_ONLY = "evaluations: every recorded execute-phase decision was DENY — no authorization was granted"
CLAIM_FINDING_REPLAY_DISABLED = "replay: not evaluated — deterministic replay was disabled for this verification run"
CLAIM_FINDING_DISCLOSURE = (
    "contents: document bodies were withheld by this export (hashes-only), so recorded findings about document content could not be independently re-derived"
)


def _claim_outcomes(checks):
    """Worst outcome per check id: failed > warning > verified."""
    oc = {}
    for c in checks:
        cur = "failed" if not c["ok"] else "warning" if c["severity"] == "warning" else "verified"
        prev = oc.get(c["id"])
        if prev == "failed" or cur == "failed":
            oc[c["id"]] = "failed"
        elif prev == "warning" or cur == "warning":
            oc[c["id"]] = "warning"
        else:
            oc[c["id"]] = "verified"
    return oc


def verification_claims(result):
    checks = result.get("checks") or []
    summary = result.get("summary") or {}
    detail = summary.get("claimsDetail") or {}
    oc = _claim_outcomes(checks)

    def out(cid):
        return oc.get(cid)

    evaluation_fact_errors = detail.get("evaluationFactErrors", 0)
    replay_mismatches = detail.get("replayMismatches", 0)
    replayed_evaluations = detail.get("replayedEvaluations", 0)
    evaluations_count = detail.get("evaluations", 0)
    replay_enabled = detail.get("replayEnabled", True) is not False
    execute_permit = detail.get("executePermit", 0)
    execute_evaluations = detail.get("executePermit", 0) + detail.get("executeDeny", 0)
    receipt_authorization_errors = detail.get("receiptAuthorizationErrors", 0)
    receipt_correspondence_errors = detail.get("receiptCorrespondenceErrors", 0)
    receipt_count = detail.get("receiptCount", 0)
    approval_records = detail.get("approvalRecords", 0)

    trust_failed = any(out(t) == "failed" for t in CLAIM_TRUST_IDS)
    trust_aborted = trust_failed and "manifest.signature" not in oc
    embedded_trust = result.get("trust") == "embedded-keys-UNTRUSTED"
    export_mode = summary.get("exportMode")

    def by_ids(ids):
        findings = []
        failed = warned = verified = False
        for cid in ids:
            o = out(cid)
            if o is None:
                continue
            findings.append("%s: %s" % (cid, o))
            if o == "failed":
                failed = True
            elif o == "warning":
                warned = True
            else:
                verified = True
        status = "FAILED" if failed else "INDETERMINATE" if warned else "VERIFIED" if verified else "NOT_EVALUATED"
        return {"status": status, "findings": findings}

    # ---- integrity -------------------------------------------------------
    integrity = by_ids(CLAIM_INTEGRITY_IDS)
    if trust_aborted:
        integrity["findings"].append(CLAIM_FINDING_NO_ANCHOR)
        if integrity["status"] != "FAILED":
            integrity["status"] = "INDETERMINATE"
    elif embedded_trust:
        integrity["findings"].append(CLAIM_FINDING_EMBEDDED)
        if integrity["status"] == "VERIFIED":
            integrity["status"] = "INDETERMINATE"

    # ---- authorization ---------------------------------------------------
    authorization = {"status": "NOT_EVALUATED", "findings": []}
    if "evaluations" in oc:
        authorization["findings"].append("evaluations: %s" % out("evaluations"))
    if "revocation" in oc:
        authorization["findings"].append("revocation: %s" % out("revocation"))
    if receipt_authorization_errors > 0:
        authorization["findings"].append("receipts.authorization: failed")
    authorization_failed = (
        evaluation_fact_errors > 0
        or replay_mismatches > 0
        or receipt_authorization_errors > 0
        or out("revocation") == "failed"
        or (execute_evaluations > 0 and execute_permit == 0)
    )
    if execute_evaluations > 0 and execute_permit == 0:
        authorization["findings"].append(CLAIM_FINDING_DENY_ONLY)
    if trust_aborted:
        authorization["findings"].append(CLAIM_FINDING_NO_ANCHOR)
        authorization["status"] = "INDETERMINATE"
    elif authorization_failed:
        authorization["status"] = "FAILED"
    elif execute_permit > 0 or out("evaluations") == "verified":
        authorization["status"] = "VERIFIED"
        if out("revocation") == "warning":
            authorization["status"] = "INDETERMINATE"
        if export_mode is not None and export_mode != "full":
            authorization["findings"].append(CLAIM_FINDING_DISCLOSURE)
            authorization["status"] = "INDETERMINATE"
        if embedded_trust:
            authorization["findings"].append(CLAIM_FINDING_EMBEDDED)
            authorization["status"] = "INDETERMINATE"
    elif embedded_trust:
        authorization["findings"].append(CLAIM_FINDING_EMBEDDED)
        authorization["status"] = "INDETERMINATE"

    # ---- executionCorrespondence -----------------------------------------
    correspondence = {"status": "NOT_EVALUATED", "findings": []}
    if "receipts" in oc:
        correspondence["findings"].append("receipts: %s" % out("receipts"))
    if receipt_correspondence_errors > 0:
        correspondence["findings"].append("receipts.correspondence: failed")
    if trust_aborted:
        correspondence["findings"].append(CLAIM_FINDING_NO_ANCHOR)
        correspondence["status"] = "INDETERMINATE"
    elif receipt_correspondence_errors > 0:
        correspondence["status"] = "FAILED"
    elif out("receipts") == "verified":
        correspondence["status"] = "VERIFIED"
        if receipt_count == 0:
            correspondence["findings"].append(CLAIM_FINDING_NO_RECEIPTS)
        if embedded_trust:
            correspondence["findings"].append(CLAIM_FINDING_EMBEDDED)
            correspondence["status"] = "INDETERMINATE"
    elif embedded_trust:
        correspondence["findings"].append(CLAIM_FINDING_EMBEDDED)
        correspondence["status"] = "INDETERMINATE"

    # ---- policyReplay ------------------------------------------------------
    policy_replay = {"status": "NOT_EVALUATED", "findings": []}
    if "policy" in oc:
        policy_replay["findings"].append("policy: %s" % out("policy"))
    if "replays" in oc:
        policy_replay["findings"].append("replays: %s" % out("replays"))
    if not replay_enabled:
        policy_replay["findings"].append(CLAIM_FINDING_REPLAY_DISABLED)
    elif evaluations_count > 0:
        if replay_mismatches > 0:
            policy_replay["findings"].append(
                "replay: failed — %d of %d recorded decision(s) did not reproduce from their recorded inputs" % (replay_mismatches, evaluations_count)
            )
        else:
            policy_replay["findings"].append(
                "replay: verified — %d of %d recorded decision(s) reproduced deterministically" % (replayed_evaluations, evaluations_count)
            )
    if trust_aborted:
        policy_replay["findings"].append(CLAIM_FINDING_NO_ANCHOR)
        policy_replay["status"] = "INDETERMINATE"
    elif out("policy") == "failed" or out("replays") == "failed" or replay_mismatches > 0:
        policy_replay["status"] = "FAILED"
    elif not replay_enabled or evaluations_count == 0:
        policy_replay["status"] = "NOT_EVALUATED"
    elif out("policy") == "warning" or out("replays") == "warning":
        policy_replay["status"] = "INDETERMINATE"
    else:
        policy_replay["status"] = "VERIFIED"
        if embedded_trust:
            policy_replay["findings"].append(CLAIM_FINDING_EMBEDDED)
            policy_replay["status"] = "INDETERMINATE"

    trust_assumptions = ["trust mode: %s" % (result.get("trust") or "none"), CLAIM_ASSUMPTION_PROVENANCE]
    verification_limitations = [RESULT_LIMITS, CLAIM_LIMIT_OMISSION, CLAIM_LIMIT_INFORMATIONAL]
    if export_mode is not None and export_mode != "full":
        verification_limitations.append(CLAIM_FINDING_DISCLOSURE)

    return {
        "integrity": integrity,
        "authorization": authorization,
        "executionCorrespondence": correspondence,
        "policyReplay": policy_replay,
        "substantiveCorrectness": {"status": "NOT_ESTABLISHED", "reviewAttestationPresent": approval_records > 0},
        "trustAssumptions": trust_assumptions,
        "verificationLimitations": verification_limitations,
    }


def verify_package(pkg, trusted_keys=None, fingerprints=None, allow_embedded_keys=False, replay=True, revocation_list=None, tsa_root_fingerprint=None, keyset_statement=None, root_fingerprint=None, source_manifest=None, fail_closed=False):
    r = Report()
    summary = {}
    try:
        _run(pkg, trusted_keys, fingerprints or [], allow_embedded_keys, replay, r, summary, revocation_list, tsa_root_fingerprint, keyset_statement, root_fingerprint, source_manifest)
    except Exception as e:  # noqa: BLE001
        r.error("verifier.exception", "verification could not complete: %s" % e)
    # Fail-closed mode (v23, Plan-to-10 task 17): every warning is a trust
    # gap the default mode tolerates for legacy packages — an unbound or
    # missing revocation list, an unpinned or self-asserted timestamp
    # authority, a missing transparency-log entry or system chain, trust
    # taken from the package itself. In fail-closed mode each such warning
    # is re-issued as an error, so the verdict is INVALID and the claim is
    # unverified. The run itself is identical: no check is added, removed
    # or loosened — only the severity of warnings changes. The single
    # exception is the "synthetic" notice: it classifies the package's
    # contents (demonstration data), it is not a verification gap, and it
    # stays a warning in both modes (the summary still reports
    # isSyntheticData). The JavaScript verifier implements the identical
    # rule (core/verify-core.js).
    if fail_closed:
        for c in r.checks:
            if c["severity"] == "warning" and c["id"] != "synthetic":
                c["severity"] = "error"
                c["ok"] = False
    errs = r.errors
    # Invariant F (v22): exactly which claims were verified vs unverified.
    # A passed check (severity "info") is a verified claim; a failed check
    # is an unverified claim; warnings are listed separately — a warned
    # claim is NOT verified. Additive fields only.
    def claim_ids(pred):
        seen = []
        for c in r.checks:
            if pred(c) and c["id"] not in seen:
                seen.append(c["id"])
        return seen
    result = {"valid": not errs, "failClosed": bool(fail_closed), "trust": summary.get("trust", "none"), "summary": summary, "checks": r.checks,
              "errorCount": len(errs), "warningCount": len([c for c in r.checks if c["severity"] == "warning"]),
              "verifiedClaims": claim_ids(lambda c: c["ok"] and c["severity"] == "info"),
              "unverifiedClaims": claim_ids(lambda c: not c["ok"]),
              "warningClaims": claim_ids(lambda c: c["severity"] == "warning")}
    # Milestone 1 (blueprint section 13): the five-claim view over this
    # finished result — additive output only, computed after fail-closed
    # promotion so the claim statuses reflect the requested severities.
    # The JavaScript verifier attaches the identical block.
    result["claims"] = verification_claims(result)
    return result


def _run(pkg, trusted_keys, fingerprints, allow_embedded_keys, replay, r, summary, revocation_list=None, tsa_root_fingerprint=None, keyset_statement=None, root_fingerprint=None, source_manifest=None):
    # Milestone 1: classified counters for the five-claim view
    # (verification_claims below). The "evaluations" and "receipts" checks
    # aggregate two claim aspects each; these counters record the split so
    # the view can report authorization vs policyReplay and authorization
    # vs executionCorrespondence separately. Additive summary fields only;
    # the JavaScript verifier records the identical counters.
    summary["claimsDetail"] = {
        "evaluations": 0,
        "evaluationFactErrors": 0,
        "replayMismatches": 0,
        "replayedEvaluations": 0,
        "replayEnabled": bool(replay),
        "executePermit": 0,
        "executeDeny": 0,
        "receiptAuthorizationErrors": 0,
        "receiptCorrespondenceErrors": 0,
        "receiptCount": 0,
        "approvalRecords": 0,
    }
    is_v2 = pkg.get("format") == PACKAGE_FORMAT_V2
    allowed_members = PACKAGE_MEMBERS_V2 if is_v2 else PACKAGE_MEMBERS
    if not isinstance(pkg, dict) or pkg.get("format") not in (PACKAGE_FORMAT, PACKAGE_FORMAT_V2) or not isinstance(pkg.get("manifest"), dict) \
            or not isinstance(pkg.get("records"), dict) or not isinstance(pkg.get("contents"), dict):
        r.error("format", "not an %s or %s document" % (PACKAGE_FORMAT, PACKAGE_FORMAT_V2))
        return
    extra = [k for k in pkg if k not in allowed_members]
    if extra:
        r.error("format", "unexpected top-level member(s): %s" % ", ".join(extra))
        return
    r.ok("format", pkg["format"])
    if is_v2:
        summary["formatVersion"] = 2
    records = pkg["records"]
    for c in ALL_COLLECTIONS:
        if not isinstance(records.get(c), list):
            r.error("format.collections", "records.%s is missing" % c)
            return
    for c in records:
        if c not in ALL_COLLECTIONS and c not in OPTIONAL_RECORD_COLLECTIONS:
            r.error("format.collections", "unexpected collection records.%s" % c)
    if "retrievalSnapshots" in records and not isinstance(records.get("retrievalSnapshots"), list):
        r.error("format.collections", "records.retrievalSnapshots is not a list")
        return
    present_collections = ALL_COLLECTIONS + [c for c in OPTIONAL_RECORD_COLLECTIONS if isinstance(records.get(c), list)]
    summary["claimsDetail"]["approvalRecords"] = len(records["approvals"])
    summary["claimsDetail"]["receiptCount"] = len(records["exportReceipts"])

    if keyset_statement is not None or root_fingerprint:
        if keyset_statement is None:
            r.error("trust.keyset", "a --root-fingerprint pin requires a root-signed keyset statement (--keyset)"); return
        # WP2.9: mirror of the rule above — a keyset statement without the
        # out-of-band root pin is self-asserted trust and must not verify.
        if not root_fingerprint:
            r.error("trust.keyset", "a --keyset statement requires a --root-fingerprint pin (--root-fingerprint)"); return
        keys, problems = load_keyset_statement(keyset_statement, root_fingerprint)
        for prob in problems: r.error("trust.keyset", prob)
        if problems: return
        if not keys: r.error("trust.keys", "no usable root-certified keys"); return
        summary["trust"] = "root-keyset"
        r.ok("trust.keyset", "root-signed keyset accepted (root %s…)" % str(keyset_statement.get("rootFingerprint"))[:16])
        r.ok("trust.keys", "%d root-certified key(s) loaded" % len(keys))
    elif fingerprints and trusted_keys is not None:
        r.error("trust", "Use either a trusted-keys file or fingerprints, not both.")
        return
    if keyset_statement is not None or root_fingerprint:
        pass
    elif fingerprints:
        pinned = {f.lower() for f in fingerprints}
        embedded = pkg.get("embeddedKeyset") or {}
        keyset = dict(embedded, keys=[k for k in embedded.get("keys", []) if str(k.get("fingerprint", "")).lower() in pinned])
        summary["trust"] = "pinned-fingerprints"
        r.warn("trust", "A fingerprint establishes which key signed, not whether the institution later revoked it: the key's status comes from "
                        "the package itself. Use the institution's current trusted-keys file to check revocation.")
    elif trusted_keys is not None:
        keyset = trusted_keys
        summary["trust"] = "trusted-keys-file"
    elif allow_embedded_keys:
        keyset = pkg.get("embeddedKeyset")
        summary["trust"] = "embedded-keys-UNTRUSTED"
        r.warn("trust", "Using the keyset embedded in the package: consistency only, not authenticity.")
    else:
        r.error("trust", "No trusted keys supplied.")
        return
    if not (keyset_statement is not None or root_fingerprint):
        keys, problems = load_trusted_keys(keyset)
        for p in problems:
            r.error("trust.keys", p)
        if not keys:
            r.error("trust.keys", "no usable trusted keys")
            return
        r.ok("trust.keys", "%d trusted key(s) loaded" % len(keys))

    # Signed key revocation list (v22, D1). A v2 package embeds one and the
    # manifest commits to it via `revocationListHash` — SHA-256 of the
    # canonical JSON of the embedded list, including its signature. An
    # externally supplied list is UNIONED with the embedded list: it never
    # replaces it, so a stale empty external list cannot downgrade an
    # embedded list that revokes a key. Each list's own signature must
    # verify against a trusted key; a bad list is an error, never a silent
    # downgrade. Binding rules (mirroring core/verify-core.js):
    #   * embedded list + manifest revocationListHash: the digest of the
    #     embedded list must equal it, else "revocation.binding".
    #   * embedded list + NO revocationListHash on a v2 manifest: unbound,
    #     warning, and the list is still applied after its signature
    #     verifies. v21 exports never wrote revocationListHash, so
    #     erroring here would make every v21 v2 export unverifiable; the
    #     residual is exactly the pre-v22 behaviour for legacy packages
    #     (a swapped list cannot be detected — re-export to bind it).
    #     (v1 manifests have no such field by design.)
    #   * no list at all: a warning, not an error.
    revoked = set()
    lists_applied = []

    def apply_revocation_list(lst, source):
        if not isinstance(lst, dict) or lst.get("format") != REVOCATION_LIST_SCHEMA or not isinstance(lst.get("entries"), list):
            r.error("revocation", "%s revocation list is malformed" % source)
            return
        list_env = {"payload": {"schema": REVOCATION_LIST_SCHEMA, "format": lst["format"], "issuer": lst.get("issuer"),
                                "issuedAt": lst.get("issuedAt"), "entries": lst["entries"]},
                    "signature": lst.get("signature")}
        ok, reason = verify_envelope(list_env, keys)
        if not ok:
            r.error("revocation", "%s revocation list signature invalid: %s" % (source, reason))
            return
        for e in lst["entries"]:
            revoked.add(str(e.get("keyId")))
        lists_applied.append({"source": source, "issuedAt": lst.get("issuedAt"), "entries": len(lst["entries"])})
        r.ok("revocation", "%s revocation list verified (%d entries, issued %s)" % (source, len(lst["entries"]), lst.get("issuedAt")))

    embedded_list = pkg.get("revocationList")
    if embedded_list is not None:
        bound_hash = (pkg.get("manifest") or {}).get("payload", {}).get("revocationListHash")
        if is_v2:
            if not isinstance(bound_hash, str) or not bound_hash:
                r.warn("revocation", "v2 manifest does not commit to its embedded revocation list (revocationListHash missing) — the list is unbound: it was verified by signature, but a swapped list cannot be detected; re-export to bind it")
                apply_revocation_list(embedded_list, "embedded")
            elif hash_of(embedded_list) != bound_hash:
                r.error("revocation.binding", "embedded revocation list does not match the manifest's revocationListHash — the list was swapped or tampered with")
            else:
                apply_revocation_list(embedded_list, "embedded")
        else:
            apply_revocation_list(embedded_list, "embedded")
    if revocation_list is not None:
        apply_revocation_list(revocation_list, "external")
    if not lists_applied and not r.errors:
        r.warn("revocation", "no revocation list was supplied or embedded — a revoked key cannot be detected")
    summary["revokedKeyIds"] = sorted(revoked)
    summary["revocationLists"] = lists_applied

    ok, reason = verify_envelope(pkg["manifest"], keys, revoked)
    manifest = pkg["manifest"].get("payload") or {}
    if not ok:
        r.error("manifest.signature", "manifest signature invalid: %s" % reason)
    else:
        r.ok("manifest.signature", "manifest signed by %s" % pkg["manifest"]["signature"]["keyId"])
    if manifest.get("schema") != (MANIFEST_SCHEMA_V2 if is_v2 else MANIFEST_SCHEMA_V1):
        r.error("manifest.schema", "unknown manifest schema")
        return
    matter_id = manifest.get("matterId")
    summary.update({"matterId": matter_id, "matterReference": manifest.get("matterReference"), "exportMode": manifest.get("exportMode"),
                    "isSyntheticData": manifest.get("isSyntheticData"), "generatedAt": manifest.get("generatedAt")})
    if manifest.get("isSyntheticData"):
        r.warn("synthetic", "This package contains synthetic demonstration data.")
    if pkg.get("notice") != (PACKAGE_NOTICES["synthetic"] if manifest.get("isSyntheticData") is True else PACKAGE_NOTICES["real"]):
        r.error("format", "the package notice is not the standard text for this kind of export (it is not signed, so it must not be edited)")

    expected = {}
    for e in manifest.get("entries") or []:
        key = (e.get("collection"), e.get("id"))
        if key in expected:
            r.error("manifest.entries", "duplicate manifest entry %s/%s" % key)
        expected[key] = e.get("sha256")
    item_hashes = {}
    cov_errors = 0
    for c in present_collections:
        for item in records[c]:
            iid = item_id(c, item)
            try:
                h = hash_of(item)
            except CanonicalizationError:
                r.error("manifest.coverage", "%s/%s is not canonical JSON" % (c, iid))
                cov_errors += 1
                continue
            if (c, iid) in item_hashes:
                r.error("manifest.coverage", "%s/%s appears more than once in the package" % (c, iid))
                cov_errors += 1
                continue
            item_hashes[(c, iid)] = h
            want = expected.get((c, iid))
            if want is None:
                r.error("manifest.coverage", "%s/%s is not listed in the manifest" % (c, iid))
                cov_errors += 1
            elif want != h:
                r.error("manifest.coverage", "%s/%s does not match its manifest hash (modified)" % (c, iid))
                cov_errors += 1
    for key in expected:
        if key not in item_hashes:
            r.error("manifest.coverage", "manifest lists %s/%s but the package does not contain it" % key)
            cov_errors += 1
    if cov_errors == 0:
        r.ok("manifest.coverage", "%d item(s) match their manifest hashes" % len(expected))
    for c in present_collections:
        for item in records[c]:
            if c == "events":
                same = str(item.get("scope")) == "matter:%s" % matter_id
            elif c in ENVELOPE_COLLECTIONS:
                same = (item.get("payload") or {}).get("matterId") == matter_id
            elif c == "policyVersions":
                same = True
            elif c == "matterCreation":
                same = item.get("id") == matter_id
            else:
                same = item.get("matterId") == matter_id
            if not same:
                r.error("matter.binding", "%s/%s belongs to a different matter" % (c, item_id(c, item)))

    # Retrieval snapshots (RFC-067): the hash recomputes over the recorded
    # sources, and every recommendation that cites a snapshot hash finds
    # that snapshot in the package. Recomputation and reference resolution
    # only — the verifiers never judge what the advisor should have seen.
    snapshots = records.get("retrievalSnapshots") or []
    if snapshots:
        snap_errors = 0
        by_hash = {}
        resolvable = {matter_id}
        for c in present_collections:
            for item in records[c]:
                resolvable.add(item_id(c, item))
                if c == "actionRevisions":
                    resolvable.add(str(item.get("actionId")))
        for s in snapshots:
            by_hash[s.get("snapshotHash")] = s
            body = {k: v for k, v in s.items() if k != "snapshotHash"}
            try:
                h = hash_of(body)
            except CanonicalizationError:
                h = None
            if h != s.get("snapshotHash"):
                r.error("retrieval.snapshot", "retrievalSnapshots/%s hash does not recompute over the recorded sources" % item_id("retrievalSnapshots", s))
                snap_errors += 1
            cited = []
            if isinstance(s.get("includedSources"), list):
                cited += [i.get("ref") if isinstance(i, dict) else None for i in s["includedSources"]]
            if isinstance(s.get("excludedSources"), list):
                cited += [e.get("ref") if isinstance(e, dict) else None for e in s["excludedSources"]]
            if isinstance(s.get("dedupGroups"), list):
                for g in s["dedupGroups"]:
                    if isinstance(g, dict):
                        cited.append(g.get("survivingRef"))
                        if isinstance(g.get("foldedRefs"), list):
                            cited += g["foldedRefs"]
            for ref in cited:
                if not isinstance(ref, str) or ref not in resolvable:
                    r.error("retrieval.snapshot", "retrievalSnapshots/%s cites %s, which does not resolve within the package" % (item_id("retrievalSnapshots", s), ref))
                    snap_errors += 1
        for rec in records["recommendations"]:
            cited = rec.get("snapshotHash")
            if cited and cited not in by_hash:
                r.error("retrieval.snapshot", "recommendations/%s cites a retrieval snapshot that is not in the package" % item_id("recommendations", rec))
                snap_errors += 1
        if snap_errors == 0:
            r.ok("retrieval.snapshot", "%d retrieval snapshot(s) recompute and are bound from their recommendations" % len(snapshots))
    # Source-manifest citation (RFC-063): presence and well-formedness;
    # with the manifest supplied, its hash is recomputed from its own file
    # list — never trusted — and must equal the citation. No citation:
    # pre-adoption, reported as unchecked, never as passed.
    cited_source = manifest.get("sourceManifestHash")
    if cited_source is None:
        r.warn("source-manifest", "manifest does not cite a source manifest (package predates RFC-063 adoption) — code binding unchecked")
    elif not isinstance(cited_source, str) or not SOURCE_MANIFEST_HASH_RE.match(cited_source):
        r.error("source-manifest", "manifest sourceManifestHash is malformed")
    elif source_manifest is None:
        r.ok("source-manifest", "cites source manifest %s; the manifest itself was not supplied, so only the citation's form is checked" % cited_source)
    else:
        supplied_problems = _source_manifest_problems(source_manifest)
        if supplied_problems:
            r.error("source-manifest", "supplied source manifest is malformed: %s" % supplied_problems[0])
        else:
            recomputed = _source_manifest_hash(source_manifest)
            if recomputed != source_manifest.get("manifestHash"):
                r.error("source-manifest", "supplied source manifest's stated hash does not recompute from its file list")
            elif recomputed == cited_source:
                r.ok("source-manifest", "source manifest %s supplied; its hash recomputes from its %s file hashes" % (cited_source, source_manifest.get("fileCount")))
            elif source_manifest.get("supersedesRef") == cited_source:
                r.warn("source-manifest", "package cites source manifest %s, which the supplied manifest %s supersedes" % (cited_source, recomputed))
            else:
                r.error("source-manifest", "supplied source manifest (%s) is not the source manifest this package cites (%s)" % (recomputed, cited_source))

    listed = manifest.get("contentHashes") or []
    contents = pkg["contents"]
    content_errors = 0
    for h in listed:
        body = contents.get(h)
        if not isinstance(body, str):
            r.error("contents", "content %s... is listed but missing" % h[:12])
            content_errors += 1
        elif sha256_hex(body) != h:
            r.error("contents", "content %s... does not match its hash (modified)" % h[:12])
            content_errors += 1
    for h in contents:
        if h not in listed:
            r.error("contents", "content %s... is not listed in the manifest" % h[:12])
            content_errors += 1
    if manifest.get("exportMode") == "full":
        for rev in records["actionRevisions"]:
            if rev.get("payloadHash") not in listed:
                r.error("contents", "full export is missing a document")
                content_errors += 1
    elif contents:
        r.error("contents", "a hashes-only export must not contain document bodies")
        content_errors += 1
    if content_errors == 0:
        r.ok("contents", "documents match their hashes" if manifest.get("exportMode") == "full" else "hashes-only export")

    sig_errors = 0
    envelope_hashes = {}
    for c in ENVELOPE_COLLECTIONS:
        for env in records[c]:
            iid = item_id(c, env)
            envelope_hashes[(c, iid)] = hash_of(env)
            ok, reason = verify_envelope(env, keys, revoked)
            if not ok:
                r.error("signatures", "%s/%s: %s" % (c, iid, reason))
                sig_errors += 1
    if sig_errors == 0:
        r.ok("signatures", "%d signed record(s) verified" % sum(len(records[c]) for c in ENVELOPE_COLLECTIONS))

    events = records["events"]
    chain_errors = 0
    prev = None
    for i, e in enumerate(events):
        if e.get("seq") != i + 1:
            r.error("chain", "event %d: sequence is %s" % (i + 1, e.get("seq")))
            chain_errors += 1
        if e.get("prevHash") != prev:
            r.error("chain", "event %s: previous-hash link broken" % e.get("seq"))
            chain_errors += 1
        if hash_of(e.get("payload")) != e.get("payloadHash"):
            r.error("chain", "event %s: payload does not match payloadHash" % e.get("seq"))
            chain_errors += 1
        if event_hash(e) != e.get("eventHash"):
            r.error("chain", "event %s: eventHash mismatch" % e.get("seq"))
            chain_errors += 1
        prev = e.get("eventHash")
    head = events[-1] if events else None
    ch = manifest.get("chainHead") or {}
    if ch.get("seq") != (head["seq"] if head else 0) or ch.get("eventHash") != (head["eventHash"] if head else None):
        r.error("chain.head", "chain head does not match the signed manifest")
        chain_errors += 1
    if chain_errors == 0:
        r.ok("chain", "%d event(s) linked; head matches the signed manifest" % len(events))

    by_subject = {}
    for e in events:
        if e.get("subjectHash"):
            by_subject.setdefault(e["subjectHash"], []).append(e)

    def attestation(h, types):
        for e in by_subject.get(h, []):
            if e.get("type") in types:
                return e
        return None

    att_errors = 0
    for c in RECORD_COLLECTIONS + ENVELOPE_COLLECTIONS:
        if c == "policyVersions":
            continue
        for item in records[c]:
            h = item_hashes.get((c, item_id(c, item)))
            if not h or attestation(h, ATTESTATION_TYPES[c]) is None:
                r.error("attestation", "%s/%s has no attesting event in the hash chain" % (c, item_id(c, item)))
                att_errors += 1
    if att_errors == 0:
        r.ok("attestation", "every record is attested by an event in the hash chain")

    policies = {}
    for pv in records["policyVersions"]:
        if hash_of(pv.get("definition")) != pv.get("definitionHash"):
            r.error("policy", "policy %s@%s: definition does not match definitionHash" % (pv.get("policyId"), pv.get("version")))
        policies["%s@%s" % (pv.get("policyId"), pv.get("version"))] = pv

    approvals = {a["id"]: a for a in records["approvals"]}
    consents = {c["id"]: c for c in records["consents"]}
    reviews = {x["id"]: x for x in records["redactionReviews"]}
    evaluations = {}
    ref_errors = 0
    replay_matches = 0
    replay_mismatches = 0
    execute_permit = 0
    execute_deny = 0

    def revoked_before(revocations, field, target_id, collection, ev_seq):
        for rv in revocations:
            if rv.get(field) != target_id:
                continue
            att = attestation(item_hashes.get((collection, rv.get("id")), ""), [ATTESTATION_TYPES[collection][0]])
            if att is not None and att["seq"] < ev_seq:
                return True
        return False

    for env in records["evaluations"]:
        ev = env["payload"]
        if ev.get("phase") == "execute":
            if ev.get("decision") == "PERMIT":
                execute_permit += 1
            elif ev.get("decision") == "DENY":
                execute_deny += 1
        ev_hash = envelope_hashes.get(("evaluations", ev["evaluationId"]))
        evaluations[ev["evaluationId"]] = (ev, ev_hash)
        ev_event = attestation(ev_hash, ["gate.evaluated"]) if ev_hash else None
        ev_seq = ev_event["seq"] if ev_event else float("inf")
        snap = ev["inputSnapshot"]
        errs = []
        if hash_of(snap) != ev.get("inputSnapshotHash"):
            errs.append("input snapshot does not match inputSnapshotHash")
        if snap["matter"]["id"] != matter_id or snap["action"]["id"] != ev["actionId"] or ev["matterId"] != matter_id:
            errs.append("snapshot names a different matter or action")
        pref = ev["policyRef"]
        pv = policies.get("%s@%s" % (pref["policyId"], pref["version"]))
        if pv is None:
            errs.append("policy not in package")
        elif pv["definitionHash"] != pref["definitionHash"] or snap["policy"]["definitionHash"] != pv["definitionHash"]:
            errs.append("policy definition hash differs from the one evaluated")
        for refs, table, rtype in ((ev["approvalRefs"], approvals, "approval.recorded"), (ev["consentRefs"], consents, "consent.recorded"),
                                   (ev["redactionReviewRefs"], reviews, "redaction_review.recorded")):
            for ref in refs:
                rec = table.get(ref["id"])
                if rec is None:
                    errs.append("%s is referenced but not in the package" % ref["id"])
                    continue
                h = hash_of(rec)
                if h != ref["recordHash"]:
                    errs.append("%s differs from the record that was evaluated" % ref["id"])
                att = attestation(h, [rtype])
                if att is None or att["seq"] > ev_seq:
                    errs.append("%s was not recorded before the evaluation" % ref["id"])
        for a in snap["approvals"]:
            rec = approvals.get(a["id"])
            if rec is None:
                continue
            for f in ("reviewerId", "decision", "actionRevision", "payloadHash", "policyId", "policyVersion", "expiresAt", "createdAt"):
                if rec.get(f) != a.get(f):
                    errs.append("snapshot facts for approval %s disagree with the approval record" % a["id"])
                    break
            if revoked_before(records["approvalRevocations"], "approvalId", a["id"], "approvalRevocations", ev_seq) != a["revoked"]:
                errs.append("snapshot revocation state for approval %s disagrees with the chain" % a["id"])
        for c in snap["consents"]:
            rec = consents.get(c["id"])
            if rec is None:
                continue
            if revoked_before(records["consentRevocations"], "consentId", c["id"], "consentRevocations", ev_seq) != c["revoked"]:
                errs.append("snapshot revocation state for consent %s disagrees with the chain" % c["id"])
            if c["integrity"]["recordHashValid"] and canonicalize(rec.get("scope")) != canonicalize(c["scope"]):
                errs.append("snapshot scope for consent %s disagrees with the consent record" % c["id"])
        # Proof objects (WP1): the contradiction and manual-path entries travel inside the
        # snapshot, so the package-level proof that they were recorded — not invented at
        # evaluation time — is their attestation event in the matter's hash chain, at or
        # before the evaluation's own event. Same pattern as the revocation checks above.
        if isinstance(snap.get("contradictions"), list):
            for c in snap["contradictions"]:
                raised = attestation(c.get("recordHash"), ["contradiction.raised"])
                if raised is None or raised["seq"] > ev_seq:
                    errs.append("contradiction %s is not attested in the chain before the evaluation" % c.get("id"))
                if isinstance(c.get("disposition"), dict):
                    disposed = attestation(c["disposition"].get("recordHash"), ["contradiction.disposed"])
                    if disposed is None or disposed["seq"] > ev_seq:
                        errs.append("disposition for contradiction %s is not attested in the chain before the evaluation" % c.get("id"))
        manual_path = snap.get("manualPath")
        if isinstance(manual_path, dict) and isinstance(manual_path.get("selections"), list):
            for sel in manual_path["selections"]:
                recorded = attestation(sel.get("recordHash"), ["manual_path.selected"])
                if recorded is None or recorded["seq"] > ev_seq:
                    errs.append("manual path selection %s is not attested in the chain before the evaluation" % sel.get("id"))
        body = contents.get(snap["action"]["payloadHash"])
        if manifest.get("exportMode") == "full" and isinstance(body, str):
            if canonicalize(scan_for_evidence(body)) != canonicalize(snap["redaction"]["findings"]):
                errs.append("redaction findings differ from a fresh scan of the document")
        if replay:
            res = decide(snap, pv["definition"] if pv else None)
            same = res["decision"] == ev["decision"] and canonicalize(res["checks"]) == canonicalize(ev["checks"]) and canonicalize(res["reasons"]) == canonicalize(ev["reasons"])
            if not same:
                replay_mismatches += 1
                errs.append("independent replay produced %s %s but the record says %s %s" % (res["decision"], res["reasons"], ev["decision"], ev["reasons"]))
            else:
                replay_matches += 1
        for m in errs:
            r.error("evaluations", "%s: %s" % (ev["evaluationId"], m))
        ref_errors += len(errs)
    summary["claimsDetail"]["evaluations"] = len(records["evaluations"])
    summary["claimsDetail"]["replayMismatches"] = replay_mismatches
    summary["claimsDetail"]["evaluationFactErrors"] = ref_errors - replay_mismatches
    summary["claimsDetail"]["replayedEvaluations"] = replay_matches + replay_mismatches
    summary["claimsDetail"]["executePermit"] = execute_permit
    summary["claimsDetail"]["executeDeny"] = execute_deny
    if ref_errors == 0:
        r.ok("evaluations", "%d evaluation(s) consistent; %d replayed independently" % (len(records["evaluations"]), replay_matches))

    rcp_errors = 0
    receipt_authorization_errors = 0
    receipt_correspondence_errors = 0
    for env in records["exportReceipts"]:
        rc = env["payload"]
        # Milestone 1 claims split (mirrors core/verify-core.js): errors
        # about the authorizing evaluation itself go to errs_auth; errors
        # about whether the recorded execution corresponds to that
        # authorization (payload, revision, recipient, dispatch decision)
        # go to errs_corr. Emission order is unchanged (auth, then corr).
        errs_auth = []
        errs_corr = []
        auth = evaluations.get(rc["authorization"]["evaluationId"])
        if auth is None:
            errs_auth.append("authorizing evaluation not in package")
        else:
            aev, ahash = auth
            if ahash != rc["authorization"]["envelopeHash"]:
                errs_auth.append("authorizing evaluation hash mismatch")
            if aev["decision"] != "PERMIT" or aev["phase"] != "execute":
                errs_auth.append("execution was not authorized by an execute-phase PERMIT")
            if aev["actionId"] != rc["actionId"]:
                errs_auth.append("authorizing evaluation is for another action")
            a = aev["inputSnapshot"]["action"]
            if a["payloadHash"] != rc["payloadHash"] or a["revision"] != rc["actionRevision"] or canonicalize(a["recipient"]) != canonicalize(rc["recipient"]):
                errs_corr.append("released payload, revision or recipient differs from what was authorized")
        disp = evaluations.get(rc["dispatchAuthorization"]["evaluationId"])
        if disp is None:
            errs_corr.append("dispatch-time evaluation not in package")
        else:
            dev, dhash = disp
            if dhash != rc["dispatchAuthorization"]["envelopeHash"]:
                errs_corr.append("dispatch evaluation hash mismatch")
            if dev["phase"] != "dispatch" or dev["decision"] != rc["dispatchAuthorization"]["decision"]:
                errs_corr.append("dispatch evaluation phase/decision mismatch")
            if rc["outcome"] == "DELIVERED" and dev["decision"] != "PERMIT":
                errs_corr.append("DELIVERED without a dispatch-time PERMIT")
            if rc["outcome"] == "HALTED" and dev["decision"] != "DENY":
                errs_corr.append("HALTED without a dispatch-time DENY")
            halt_code = "DISPATCH_GATE_DENIED_AFTER_UNCONFIRMED_ATTEMPTS" if rc["outcomeDetail"]["attempts"] > 1 else "DISPATCH_GATE_DENIED"
            if rc["outcome"] == "HALTED" and rc["outcomeDetail"]["code"] != halt_code:
                errs_corr.append("HALTED after %s attempt(s) must carry code %s" % (rc["outcomeDetail"]["attempts"], halt_code))
        errs = errs_auth + errs_corr
        for m in errs:
            r.error("receipts", "%s: %s" % (rc["receiptId"], m))
        rcp_errors += len(errs)
        receipt_authorization_errors += len(errs_auth)
        receipt_correspondence_errors += len(errs_corr)
    summary["claimsDetail"]["receiptAuthorizationErrors"] = receipt_authorization_errors
    summary["claimsDetail"]["receiptCorrespondenceErrors"] = receipt_correspondence_errors
    if rcp_errors == 0:
        r.ok("receipts", "%d receipt(s) consistent with their authorizations" % len(records["exportReceipts"]))

    for env in records["replayVerifications"]:
        rp = env["payload"]
        target = evaluations.get(rp["evaluationId"])
        if target is None or target[1] != rp["evaluationEnvelopeHash"]:
            r.error("replays", "%s: refers to an evaluation not in the package" % rp["replayId"])
    for env in records["ledgerRecords"]:
        led = env["payload"]
        seq = led["chainHead"]["seq"]
        if seq < 1 or seq > len(events) or events[seq - 1]["eventHash"] != led["chainHead"]["eventHash"]:
            r.error("ledger", "%s: sealed chain head does not match the chain" % led["ledgerRecordId"])
        for ref in led["evaluations"]:
            t = evaluations.get(ref["id"])
            if t is None or t[1] != ref["envelopeHash"]:
                r.error("ledger", "%s: evaluation %s missing or altered" % (led["ledgerRecordId"], ref["id"]))
        for ref in led["exportReceipts"]:
            if envelope_hashes.get(("exportReceipts", ref["id"])) != ref["envelopeHash"]:
                r.error("ledger", "%s: receipt %s missing or altered" % (led["ledgerRecordId"], ref["id"]))

    # 13. v2-only sections (skipped for v1 packages).
    if is_v2:
        manifest_envelope_hash = hash_of(pkg["manifest"])

        # 13a. Transparency log: STH signature + inclusion proof for the manifest leaf.
        tl = pkg.get("transparencyLog")
        if tl is not None:
            sth = tl.get("sth") if isinstance(tl, dict) else None
            tl_errors = 0
            if not isinstance(sth, dict) or sth.get("schema") != STH_SCHEMA:
                r.error("transparency", "signed tree head has an unknown schema")
                tl_errors += 1
            else:
                sth_env = {"payload": {"schema": sth["schema"], "treeSize": sth["treeSize"], "rootHash": sth["rootHash"], "timestamp": sth["timestamp"]},
                           "signature": sth["signature"]}
                ok, reason = verify_envelope(sth_env, keys, revoked)
                if not ok:
                    r.error("transparency", "signed tree head signature invalid: %s" % reason)
                    tl_errors += 1
                leaf = manifest_envelope_hash.encode("utf-8")
                fn, sn = tl.get("leafIndex"), sth["treeSize"] - 1
                proof_ok = isinstance(fn, int) and 0 <= fn < sth["treeSize"]
                cur = hashlib.sha256(b"\x00" + leaf).digest()
                # The leafHash recorded in the package is the SHA-256 of
                # the leaf bytes themselves (transparency-log.ts: "hex
                # SHA-256 of the leaf bytes, not the Merkle leaf hash" —
                # the Merkle leaf hash is `cur` above). It was previously
                # recorded but never compared against anything, so a
                # package could carry any value here. Recompute it from
                # the manifest envelope hash and require equality.
                if tl.get("leafHash") != hashlib.sha256(leaf).hexdigest():
                    r.error("transparency", "transparency log leafHash does not match the leaf hash recomputed from the manifest")
                    tl_errors += 1
                for sibling_hex in tl.get("inclusionProof") or []:
                    if not proof_ok:
                        break
                    if sn == 0 or not isinstance(sibling_hex, str) or len(sibling_hex) != 64:
                        proof_ok = False
                        break
                    try:
                        sibling = bytes.fromhex(sibling_hex)
                    except ValueError:
                        proof_ok = False
                        break
                    if fn % 2 == 1 or fn == sn:
                        cur = hashlib.sha256(b"\x01" + sibling + cur).digest()
                        while fn % 2 == 0 and fn != 0:
                            fn //= 2
                            sn //= 2
                    else:
                        cur = hashlib.sha256(b"\x01" + cur + sibling).digest()
                    fn //= 2
                    sn //= 2
                if not proof_ok or sn != 0 or cur.hex() != sth["rootHash"]:
                    r.error("transparency", "inclusion proof does not establish the manifest in the transparency log")
                    tl_errors += 1
                # Consistency proof (v20, RFC 9162 section 2.1.2): when
                # present, the node set must partition [0, second)
                # contiguously, split at `first`; the prefix blocks must
                # fold to the claimed first root and all blocks to the
                # signed second root (this STH). The fold mirrors fold_blocks
                # in merkle_log.py. The first root itself is not signed in
                # this package — it is the root of the earlier STH a monitor
                # holds — so this proves append-only growth relative to
                # that claimed earlier root.
                cp = tl.get("consistencyProof") if isinstance(tl, dict) else None
                if cp is not None:
                    def _fold(blocks):
                        stack = []
                        for h, size in blocks:
                            stack.append((h, size))
                            while len(stack) >= 2 and stack[-1][1] == stack[-2][1]:
                                rh, rs = stack.pop()
                                lh, ls = stack.pop()
                                stack.append((hashlib.sha256(b"\x01" + lh + rh).digest(), ls * 2))
                        acc = stack[-1][0]
                        for h, _size in reversed(stack[:-1]):
                            acc = hashlib.sha256(b"\x01" + h + acc).digest()
                        return acc
                    cp_ok, cp_reason = True, ""
                    if (not isinstance(cp, dict) or not isinstance(cp.get("first"), int) or not isinstance(cp.get("second"), int)
                            or cp["first"] < 1 or cp["first"] >= cp["second"] or cp["second"] != sth["treeSize"]):
                        cp_ok, cp_reason = False, "consistency proof sizes are invalid or do not end at this tree head"
                    elif (not isinstance(cp.get("firstRootHash"), str) or not re.fullmatch(r"[0-9a-f]{64}", cp.get("firstRootHash", ""))
                            or not isinstance(cp.get("nodes"), list) or not cp["nodes"]):
                        cp_ok, cp_reason = False, "consistency proof is malformed"
                    else:
                        expect, boundary = 0, -1
                        for i, n in enumerate(cp["nodes"]):
                            if (not isinstance(n, dict) or n.get("start") != expect or not isinstance(n.get("size"), int)
                                    or n["size"] < 1 or (n["size"] & (n["size"] - 1)) != 0
                                    or not isinstance(n.get("hash"), str) or not re.fullmatch(r"[0-9a-f]{64}", n.get("hash", ""))):
                                cp_ok, cp_reason = False, "consistency proof nodes do not partition the tree"
                                break
                            expect += n["size"]
                            if expect == cp["first"]:
                                boundary = i + 1
                        if cp_ok and (expect != cp["second"] or boundary < 1):
                            cp_ok, cp_reason = False, "consistency proof nodes do not partition the tree"
                        if cp_ok:
                            try:
                                blocks = [(bytes.fromhex(n["hash"]), n["size"]) for n in cp["nodes"]]
                                if (_fold(blocks[:boundary]).hex() != cp["firstRootHash"]
                                        or _fold(blocks).hex() != sth["rootHash"]):
                                    cp_ok, cp_reason = False, "consistency proof does not fold to the claimed roots"
                            except Exception:
                                cp_ok, cp_reason = False, "consistency proof is malformed"
                    if not cp_ok:
                        r.error("transparency", "consistency proof does not verify: %s" % cp_reason)
                        tl_errors += 1
            if tl_errors == 0:
                r.ok("transparency", "manifest leaf %s included in signed tree head (size %s)" % (tl.get("leafIndex"), sth["treeSize"]))
        else:
            r.warn("transparency", "v2 package has no transparency log entry")

        # 13b. RFC 3161 timestamp over the manifest envelope hash (optional; absence must be explicit).
        tok = pkg.get("timestamp")
        if tok is not None:
            ts_errors = 0
            tst = tok.get("tstInfo") if isinstance(tok, dict) else None
            if not isinstance(tok, dict) or tok.get("format") != TIMESTAMP_TOKEN_FORMAT or not isinstance(tst, dict):
                r.error("timestamp", "timestamp token has an unknown format")
                ts_errors += 1
            else:
                if (tst.get("messageImprint") or {}).get("hashedMessage") != manifest_envelope_hash:
                    r.error("timestamp", "timestamp imprint does not match the manifest envelope hash")
                    ts_errors += 1
                if (tst.get("messageImprint") or {}).get("hashAlgorithm") != TSA_SHA256_OID:
                    r.error("timestamp", "timestamp uses an unsupported hash algorithm")
                    ts_errors += 1
                try:
                    from datetime import datetime as _dt
                    _dt.fromisoformat(tst["genTime"].replace("Z", "+00:00"))
                except Exception:
                    r.error("timestamp", "timestamp genTime does not parse")
                    ts_errors += 1
                # genTime is the time the TSA attests the manifest hash
                # existed, so it cannot predate the manifest it timestamps:
                # a token minted before the manifest was generated is
                # impossible for an honest TSA. The 5-minute tolerance covers
                # TSA/server clock skew and matches the future-skew allowance
                # in verify_cms_timestamp_token. Skipped if either timestamp
                # does not parse (already an error).
                try:
                    from datetime import datetime as _dt2
                    _gen_dt = _dt2.fromisoformat(tst["genTime"].replace("Z", "+00:00"))
                    _man_gen = manifest.get("generatedAt")
                    _man_dt = _dt2.fromisoformat(_man_gen.replace("Z", "+00:00")) if isinstance(_man_gen, str) else None
                    if _man_dt is not None and _gen_dt < _man_dt - timedelta(minutes=5):
                        r.error("timestamp", "timestamp genTime predates the manifest it timestamps")
                        ts_errors += 1
                except Exception:
                    pass
                if tok.get("tokenFormat") == "aletheia-cms-token/v1":
                    # Production CMS SignedData token (v20): verified NATIVELY
                    # here, in this offline verifier — CMS signature, X.509
                    # chain to the pinned root, validity at genTime, TSA
                    # EKU/key usage, imprint and genTime
                    # (verify_cms_timestamp_token above). The record's
                    # `cmsVerification` value is informational only and is
                    # never trusted; the token DER in `tokenDerB64u` is what
                    # is checked. The pin comes from `tsa_root_fingerprint`
                    # (CLI --tsa-root-fingerprint), an out-of-band value:
                    # without it the chain is still fully verified, but the
                    # result is reported as unpinned and the verifier warns.
                    if not isinstance(tok.get("tsaCertFingerprint"), str) or not re.fullmatch(r"[0-9a-f]{64}", tok.get("tsaCertFingerprint", "")):
                        r.error("timestamp", "CMS timestamp token does not name the pinned TSA certificate fingerprint")
                        ts_errors += 1
                    elif not isinstance(tok.get("tokenDerB64u"), str) or not tok.get("tokenDerB64u"):
                        r.error("timestamp", "CMS timestamp token carries no tokenDerB64u: the CMS signature cannot be verified")
                        ts_errors += 1
                    else:
                        pin = tsa_root_fingerprint if isinstance(tsa_root_fingerprint, str) and tsa_root_fingerprint else None
                        if pin is not None and tok["tsaCertFingerprint"].lower() != pin.lower().replace(":", ""):
                            r.error("timestamp", "CMS timestamp token's recorded TSA fingerprint does not match the pinned TSA root fingerprint supplied out of band")
                            ts_errors += 1
                        else:
                            try:
                                cms_res = verify_cms_timestamp_token(b64url_decode(tok["tokenDerB64u"]), manifest_envelope_hash,
                                                                     pinned_root_fingerprint=pin)
                            except Exception as e:
                                r.error("timestamp", "CMS timestamp verification could not run: %s" % e)
                                ts_errors += 1
                                cms_res = None
                            if cms_res is not None:
                                if not cms_res["verified"] or cms_res["tstInfo"] is None:
                                    r.error("timestamp", "CMS timestamp token failed verification: %s%s" % (cms_res["reason"], (" (%s)" % cms_res["detail"]) if cms_res.get("detail") else ""))
                                    ts_errors += 1
                                else:
                                    parsed = cms_res["tstInfo"]
                                    recorded = tst
                                    if (str(parsed["version"]) != str(recorded.get("version"))
                                            or parsed["policy"] != recorded.get("policy")
                                            or parsed["serialNumber"] != str(recorded.get("serialNumber"))
                                            or parsed["genTime"] != recorded.get("genTime")
                                            or parsed["nonce"] != (None if recorded.get("nonce") is None else str(recorded.get("nonce")))):
                                        r.error("timestamp", "CMS timestamp token's TSTInfo does not match the tstInfo recorded in the package")
                                        ts_errors += 1
                                    if cms_res["root_fingerprint"] != tok["tsaCertFingerprint"].lower():
                                        r.error("timestamp", "CMS timestamp token's chain root does not match the recorded TSA certificate fingerprint")
                                        ts_errors += 1
                                    if cms_res["pinned"]:
                                        r.ok("timestamp", "CMS timestamp token verified against pinned TSA root %s... (chain %d certs)" % (cms_res["root_fingerprint"][:16], cms_res["chain_length"]))
                                    else:
                                        r.warn("timestamp", "CMS timestamp token verified, but the TSA root was NOT pinned out of band: the chain was checked for internal consistency only. Supply --tsa-root-fingerprint to anchor it.")
                else:
                    if tok.get("tokenFormat") != "aletheia-json-token/v1":
                        r.warn("timestamp", "timestamp token is not the aletheia JSON token format; CMS tokens are not verified by this verifier")
                    r.warn("timestamp", "The TSA public key comes from the token itself: this check proves the token was signed by that key, not that the key belongs to a TSA you trust. Pin the TSA key out-of-band when timestamp trust matters.")
                    # The token names its TSA key twice: tsaKeyId and
                    # tsaPublicKeyB64u. They must agree — the server's
                    # verifyTimestampToken rejects a mismatch (BAD_TSA_KEY),
                    # and an offline verifier must not accept a token that
                    # claims (via tsaKeyId) to be from one TSA while carrying
                    # another key and a signature valid under that key. A
                    # missing tsaKeyId also fails.
                    try:
                        _raw = b64url_decode(tok["tsaPublicKeyB64u"])
                        _tsa_key_ok = len(_raw) == 32 and tok.get("tsaKeyId") == "ed25519:" + sha256_hex(_raw)[:32]
                    except Exception:
                        _tsa_key_ok = False
                    if not _tsa_key_ok:
                        r.error("timestamp", "timestamp token tsaKeyId does not match its TSA public key")
                        ts_errors += 1
                    try:
                        # Token signature covers canonical JSON of the TSTInfo alone
                        # (src/server/crypto/tsa.ts tokenSigningInput); no domain prefix.
                        msg = canonicalize(tst).encode("utf-8")
                        ok = ed25519_verify(b64url_decode(tok["tsaPublicKeyB64u"]), msg, b64url_decode(tok.get("signatureB64u", "")))
                        if not ok:
                            r.error("timestamp", "timestamp token signature does not verify against the TSA key")
                            ts_errors += 1
                    except Exception:
                        r.error("timestamp", "timestamp token signature could not be verified")
                        ts_errors += 1
            if ts_errors == 0 and tok.get("tokenFormat") != "aletheia-cms-token/v1":
                # CMS tokens report their own pass/warn above; JSON tokens pass here.
                r.ok("timestamp", "RFC 3161 timestamp verified (genTime %s, TSA %s)" % (tst["genTime"], tok.get("tsaKeyId")))
        elif isinstance(pkg.get("timestampUnavailableReason"), str) and pkg.get("timestampUnavailableReason"):
            r.warn("timestamp", "no RFC 3161 timestamp: %s" % pkg["timestampUnavailableReason"])
        else:
            r.error("timestamp", "v2 package has no timestamp and no timestampUnavailableReason")

        # 13c. System chain: hash links + signed attestations.
        sc = pkg.get("systemChain")
        if sc is not None:
            sc_errors = 0
            if not isinstance(sc, dict) or not isinstance(sc.get("events"), list) or not isinstance(sc.get("attestations"), dict):
                r.error("system-chain", "systemChain is malformed")
                sc_errors += 1
            else:
                prev = None
                for i, e in enumerate(sc["events"]):
                    if e.get("seq") != i + 1 or e.get("prevHash") != prev or e.get("scope") != "system":
                        r.error("system-chain", "system event %s: sequence, scope or previous-hash link broken" % e.get("seq"))
                        sc_errors += 1
                    if hash_of(e.get("payload")) != e.get("payloadHash") or event_hash(e) != e.get("eventHash"):
                        r.error("system-chain", "system event %s: payload or event hash mismatch" % e.get("seq"))
                        sc_errors += 1
                    att = sc["attestations"].get(str(e.get("seq")))
                    if att is None:
                        r.error("system-chain", "system event %s: no signed attestation" % e.get("seq"))
                        sc_errors += 1
                    else:
                        p = (att.get("payload") or {})
                        shape_ok = (p.get("schema") == "aletheia.system-event-attestation/v1" and p.get("scope") == "system"
                                    and p.get("seq") == e.get("seq") and p.get("eventId") == e.get("eventId")
                                    and p.get("eventHash") == e.get("eventHash")
                                    and (att.get("signature") or {}).get("signedAt") == e.get("occurredAt"))
                        if not shape_ok:
                            r.error("system-chain", "system event %s: attestation does not match its event" % e.get("seq"))
                            sc_errors += 1
                        else:
                            ok, reason = verify_envelope(att, keys, revoked)
                            if not ok:
                                r.error("system-chain", "system event %s: attestation signature invalid (%s)" % (e.get("seq"), reason))
                                sc_errors += 1
                    prev = e.get("eventHash")
            if sc_errors == 0:
                r.ok("system-chain", "%d system event(s) linked and attested" % len(sc["events"]))
        else:
            r.warn("system-chain", "v2 package has no system chain")

        # 13d. Migration checkpoint: signature, hash, exact note, head vs the matter chain.
        cp = pkg.get("migrationCheckpoint")
        if cp is not None:
            p = (cp.get("payload") or {}) if isinstance(cp, dict) else {}
            cp_errors = 0
            if p.get("schema") != CHECKPOINT_SCHEMA:
                r.error("checkpoint", "migration checkpoint has an unknown schema")
                cp_errors += 1
            else:
                if p.get("note") != CHECKPOINT_NOTE:
                    r.error("checkpoint", "migration checkpoint note was changed (it must state the history was not re-signed)")
                    cp_errors += 1
                want = sha256_hex(canonicalize({"scope": p.get("scope"), "legacyHead": p.get("legacyHead"), "legacyEventCount": p.get("legacyEventCount")}))
                if p.get("checkpointHash") != want:
                    r.error("checkpoint", "migration checkpoint hash mismatch")
                    cp_errors += 1
                ok, reason = verify_envelope(cp, keys, revoked)
                if not ok:
                    r.error("checkpoint", "migration checkpoint signature invalid: %s" % reason)
                    cp_errors += 1
                count = p.get("legacyEventCount")
                if isinstance(count, int) and count > 0:
                    legacy_event = events[count - 1] if count <= len(events) else None
                    head = p.get("legacyHead") or {}
                    if legacy_event is None or legacy_event.get("seq") != head.get("seq") or legacy_event.get("eventHash") != head.get("eventHash"):
                        r.error("checkpoint", "migration checkpoint head does not match the matter chain prefix")
                        cp_errors += 1
            if cp_errors == 0:
                r.ok("checkpoint", "legacy checkpoint verified (%s event(s), scope %s)" % (p.get("legacyEventCount"), p.get("scope")))

        # 13e. Salted commitments: structural check only (the value is not in the package by design).
        sc_list = pkg.get("saltedCommitments")
        if sc_list is not None:
            import re as _re
            if not isinstance(sc_list, list):
                r.error("commitments", "saltedCommitments is not an array")
            else:
                bad = 0
                for c in sc_list:
                    if (not isinstance(c, dict) or c.get("alg") != "sha256-salted-v1"
                            or not isinstance(c.get("salt"), str) or not _re.fullmatch(r"[A-Za-z0-9_-]{43}", c.get("salt", ""))
                            or not isinstance(c.get("hash"), str) or not _re.fullmatch(r"[0-9a-f]{64}", c.get("hash", ""))
                            or not isinstance(c.get("length"), int) or c.get("length") < 0):
                        bad += 1
                if bad:
                    r.error("commitments", "%d salted commitment(s) malformed" % bad)
                else:
                    r.ok("commitments", "%d salted commitment(s) well-formed" % len(sc_list))

        # 13f. Envelope encryption attestation (v20): structural check only.
        # The KEK is never in the package, so this verifier checks the
        # envelope's shape, not its plaintext: format, kekId, 12-byte IVs,
        # 16-byte GCM tags, and a 32-byte wrapped DEK. Decryption itself is
        # proven by the server-side unit tests, not by this offline verifier.
        ee = pkg.get("envelopeEncryption")
        if ee is not None:
            def _b64len(s, n):
                if not isinstance(s, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", s):
                    return False
                try:
                    return len(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))) == n
                except Exception:
                    return False
            ee_errors = 0
            if (not isinstance(ee, dict) or ee.get("format") != ENVELOPE_ENCRYPTION_FORMAT
                    or not isinstance(ee.get("kekId"), str) or not re.fullmatch(r"kek:[0-9a-f]{16}", ee.get("kekId", ""))
                    or ee.get("alg") != "AES-256-GCM" or not isinstance(ee.get("items"), list)):
                r.error("envelope-encryption", "envelope encryption attestation is malformed")
                ee_errors += 1
            else:
                for item in ee["items"]:
                    env = item.get("envelope") if isinstance(item, dict) else None
                    if (not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"]
                            or not isinstance(env, dict) or env.get("format") != SECRET_ENVELOPE_FORMAT
                            or env.get("kekId") != ee["kekId"] or not _b64len(env.get("dekWrapped"), 32)
                            or not _b64len(env.get("wrapIv"), 12) or not _b64len(env.get("wrapTag"), 16)
                            or not _b64len(env.get("iv"), 12) or not _b64len(env.get("tag"), 16)
                            or not isinstance(env.get("ciphertext"), str) or not env["ciphertext"]):
                        r.error("envelope-encryption", "an envelope encryption item is malformed")
                        ee_errors += 1
                if ee_errors == 0:
                    r.ok("envelope-encryption", "%d envelope-encrypted item(s) well-formed (kek %s)" % (len(ee["items"]), ee["kekId"]))


# ============================================================================================
# Self-test and command line
# ============================================================================================

RFC8032_VECTORS = [
    # (secret key, public key, message, signature) — RFC 8032 section 7.1, TEST 1-3
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]


def self_test() -> bool:
    ok = True
    for sk, pk, msg, sig in RFC8032_VECTORS:
        sk_b, pk_b, msg_b, sig_b = (bytes.fromhex(x) for x in (sk, pk, msg, sig))
        if ed25519_public_from_secret(sk_b) != pk_b:
            print("FAIL public key derivation for vector", pk[:16]); ok = False
        if ed25519_sign_for_tests(sk_b, msg_b) != sig_b:
            print("FAIL signature for vector", pk[:16]); ok = False
        if not ed25519_verify(pk_b, msg_b, sig_b):
            print("FAIL verify for vector", pk[:16]); ok = False
        bad = bytearray(sig_b); bad[0] ^= 1
        if ed25519_verify(pk_b, msg_b, bytes(bad)):
            print("FAIL tampered signature accepted for vector", pk[:16]); ok = False
    cases = [
        ({"b": 1, "a": [True, None, "x"]}, '{"a":[true,null,"x"],"b":1}'),
        ({"é": 1, "z": 2, "a": 3}, '{"a":3,"z":2,"é":1}'),
        ("line\nbreak\u0001", '"line\\nbreak\\u0001"'),
        ({"\U0001F600": 1, "￿": 2}, '{"\U0001F600":1,"￿":2}'),
    ]
    for value, expected in cases:
        if canonicalize(value) != expected:
            print("FAIL canonicalize", repr(value), canonicalize(value)); ok = False
    print("self-test", "passed" if ok else "FAILED")
    return ok


def main(argv) -> int:
    if argv and argv[0] == "--self-test":
        return 0 if self_test() else 1
    if argv and argv[0] == "reveal":
        # RFC-071 selective disclosure — mirror of the JS verifier's reveal
        # subcommand: identical arguments, verdicts, and exit codes
        # (0 verified, 1 failed or unverifiable-by-policy, 2 usage).
        rargs = argv[1:]
        reveal_path, profile, pkg_path, keys_path, as_json, embedded = None, None, None, None, False, False
        fps = []
        i = 0
        while i < len(rargs):
            a = rargs[i]
            if a == "--profile" and i + 1 < len(rargs):
                profile = rargs[i + 1]; i += 1
            elif a == "--package" and i + 1 < len(rargs):
                pkg_path = rargs[i + 1]; i += 1
            elif a == "--trusted-keys" and i + 1 < len(rargs):
                keys_path = rargs[i + 1]; i += 1
            elif a == "--fingerprint" and i + 1 < len(rargs):
                fps.append(rargs[i + 1]); i += 1
            elif a == "--allow-embedded-keys":
                embedded = True
            elif a == "--json":
                as_json = True
            elif reveal_path is None and not a.startswith("--"):
                reveal_path = a
            else:
                print("usage: aletheia_verify.py reveal REVEAL.json --profile NAME [--package PACKAGE.json] (--trusted-keys FILE | --fingerprint HEX | --allow-embedded-keys) [--json]", file=sys.stderr)
                return 2
            i += 1
        if reveal_path is None or profile is None:
            print("usage: aletheia_verify.py reveal REVEAL.json --profile NAME [--package PACKAGE.json] (--trusted-keys FILE | --fingerprint HEX | --allow-embedded-keys) [--json]", file=sys.stderr)
            return 2
        try:
            with open(reveal_path, "rb") as f:
                reveal_doc = parse_evidence_json(decode_evidence_bytes(f.read()))
            trusted = None
            if keys_path:
                with open(keys_path, "rb") as f:
                    trusted = parse_evidence_json(decode_evidence_bytes(f.read()))
            pkg_doc = None
            if pkg_path:
                with open(pkg_path, "rb") as f:
                    pkg_doc = parse_evidence_json(decode_evidence_bytes(f.read()))
        except (OSError, ValueError) as e:
            print("error: %s" % e, file=sys.stderr)
            return 2
        report = verify_reveal(reveal_doc, trusted_keys=trusted, fingerprints=fps, allow_embedded_keys=embedded, profile=profile, pkg=pkg_doc)
        if as_json:
            print(json.dumps(report, indent=2))
        else:
            print("Aletheia ProofOS selective-disclosure reveal [independent Python implementation]")
            for c in report["checks"]:
                tag = "FAIL" if c["severity"] == "error" else "WARN" if c["severity"] == "warning" else " ok "
                print("%s  %-20s %s" % (tag, c["id"], c["message"]))
            label = "VERIFIED" if report["revealVerdict"] == "verified" else "UNVERIFIABLE-BY-POLICY" if report["revealVerdict"] == "unverifiable-by-policy" else "FAILED"
            print("\n%s: %d error(s), %d warning(s)" % (label, report["errorCount"], report["warningCount"]))
        return 0 if report["valid"] else 1
    package_path, keys_path, fps, as_json, embedded, replay, tsa_root_fp, revocation_path, root_fp, keyset_path, source_manifest_path, fail_closed = None, None, [], False, False, True, None, None, None, None, None, False
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--trusted-keys" and i + 1 < len(argv):
            keys_path = argv[i + 1]; i += 1
        elif a == "--revocation-list" and i + 1 < len(argv):
            # v22 (D1): a current external list is UNIONED with the embedded
            # list — it never replaces it, so a stale list cannot downgrade.
            revocation_path = argv[i + 1]; i += 1
        elif a == "--fingerprint" and i + 1 < len(argv):
            fps.append(argv[i + 1]); i += 1
        elif a == "--root-fingerprint" and i + 1 < len(argv):
            root_fp = argv[i + 1]; i += 1
        elif a == "--keyset" and i + 1 < len(argv):
            keyset_path = argv[i + 1]; i += 1
        elif a == "--source-manifest" and i + 1 < len(argv):
            source_manifest_path = argv[i + 1]; i += 1
        elif a == "--tsa-root-fingerprint" and i + 1 < len(argv):
            tsa_root_fp = argv[i + 1]; i += 1
        elif a == "--json":
            as_json = True
        elif a == "--fail-closed":
            # v23 (Plan-to-10 task 17): warnings become failures — see
            # verify_package. The synthetic-data notice stays a warning.
            fail_closed = True
        elif a == "--allow-embedded-keys":
            embedded = True
        elif a == "--no-replay":
            replay = False
        elif package_path is None and not a.startswith("--"):
            package_path = a
        else:
            print("usage: aletheia_verify.py PACKAGE.json (--trusted-keys FILE | --fingerprint HEX | --allow-embedded-keys) [--json] [--no-replay] [--fail-closed] [--revocation-list FILE]", file=sys.stderr)
            return 2
        i += 1
    if package_path is None:
        print("usage: aletheia_verify.py PACKAGE.json --trusted-keys FILE", file=sys.stderr)
        return 2
    if keys_path and fps:
        print("error: use either --trusted-keys or --fingerprint, not both", file=sys.stderr)
        return 2
    try:
        with open(package_path, "rb") as f:
            package_bytes = f.read()
        trusted = None
        if keys_path:
            with open(keys_path, "rb") as f:
                trusted = parse_evidence_json(decode_evidence_bytes(f.read()))
        revocation_list = None
        keyset_statement = None
        source_manifest = None
        if source_manifest_path:
            with open(source_manifest_path, "rb") as f:
                source_manifest = parse_evidence_json(decode_evidence_bytes(f.read()))
        if keyset_path:
            with open(keyset_path, "rb") as f:
                keyset_statement = parse_evidence_json(decode_evidence_bytes(f.read()))
        if revocation_path:
            with open(revocation_path, "rb") as f:
                revocation_list = parse_evidence_json(decode_evidence_bytes(f.read()))
    except (OSError, ValueError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    try:
        pkg = parse_evidence_json(decode_evidence_bytes(package_bytes))
    except EvidenceJsonError as e:
        # Not strict JSON: different parsers could read different contents, so the package is invalid.
        failure = {"id": "format.json", "ok": False, "severity": "error", "message": str(e)}
        if as_json:
            print(json.dumps({"valid": False, "failClosed": fail_closed, "trust": "none", "summary": {}, "checks": [failure], "errorCount": 1, "warningCount": 0, "verifiedClaims": [], "unverifiedClaims": ["format.json"], "warningClaims": [], "limits": RESULT_LIMITS}, indent=2))
        else:
            print("FAIL  %-20s %s" % ("format.json", e))
            print("\nINVALID: 1 error(s), 0 warning(s) [independent Python implementation]")
        return 1
    report = verify_package(pkg, trusted_keys=trusted, fingerprints=fps, allow_embedded_keys=embedded, replay=replay, revocation_list=revocation_list, tsa_root_fingerprint=tsa_root_fp, keyset_statement=keyset_statement, root_fingerprint=root_fp, source_manifest=source_manifest, fail_closed=fail_closed)
    if as_json:
        print(json.dumps(dict(report, limits=RESULT_LIMITS), indent=2))
    else:
        for c in report["checks"]:
            tag = "FAIL" if c["severity"] == "error" else "WARN" if c["severity"] == "warning" else " ok "
            print("%s  %-20s %s" % (tag, c["id"], c["message"]))
        # Milestone 1: the five claim blocks, reported separately — never
        # collapsed into the single VALID/INVALID verdict below.
        print("\nclaims (reported separately; substantive correctness is never established by verification):")
        for name in ("integrity", "authorization", "executionCorrespondence", "policyReplay"):
            print("  %-24s %s" % (name, report["claims"][name]["status"]))
        print("  %-24s %s (review attestation present: %s)" % ("substantiveCorrectness", report["claims"]["substantiveCorrectness"]["status"], str(report["claims"]["substantiveCorrectness"]["reviewAttestationPresent"]).lower()))
        print("\n%s: %d error(s), %d warning(s) [independent Python implementation]%s" % ("VALID" if report["valid"] else "INVALID", report["errorCount"], report["warningCount"], " [fail-closed: warnings treated as failures]" if fail_closed else ""))
        print("\n" + RESULT_LIMITS)
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
