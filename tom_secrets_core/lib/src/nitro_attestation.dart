// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** AWS Nitro Enclaves attestation documents and the key release
/// they unlock (security.md, Measured key release; protocol.md 6.11):
///
/// - [tomSecretsVerifyNitroAttestation] checks a document the enclave's
///   Nitro Secure Module signed: a COSE_Sign1 (ES384) over a CBOR map,
///   whose certificate chains up to the pinned AWS Nitro root
///   ([tomSecretsNitroRootPem], SHA-256 fingerprint
///   `641A0321...79BB5B`), valid at the given time, signed by the leaf's
///   key; optionally fresh, bound to a nonce and to expected PCRs, never a
///   debug-mode enclave unless allowed.
/// - [tomSecretsNitroReleaseRefusal] is what a key release decides on: the
///   PCRs a key policy names (`kms:RecipientAttestation:PCR<n>`,
///   `ImageSha384` for PCR0) against the document's.
/// - [tomSecretsOpenNitroRecipientCiphertext] opens what AWS KMS answers
///   to such a release (`CiphertextForRecipient`): a CMS EnvelopedData
///   whose content key is wrapped with RSAES-OAEP-SHA-256 to the RSA public
///   key the document carries, the content AES-256-CBC.
/// - [tomSecretsNitroKeyPolicyCondition] writes the condition a KMS key
///   policy releases to an image with.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:pointycastle/export.dart';
import 'package:tom_secrets_client/admin.dart'
    show tomSecretsNitroPcrState;

import 'package:tom_secrets_attestation/x509.dart';

// The key policy's condition, the PCR state and the policy writer live in
// tom_secrets_client, where tsm (which links no core) uses them too.
export 'package:tom_secrets_client/admin.dart'
    show
        tomSecretsNitroKeyPolicyCondition,
        tomSecretsNitroPcrState,
        tomSecretsNitroPcrsOfState,
        tomSecretsNitroPcrsOfJson,
        tomSecretsNitroPcrStatePattern,
        tomSecretsEnclaveKeyPolicy,
        tomSecretsEnclavePolicyPcrs,
        tomSecretsEnclavePlatform,
        tomSecretsEnclaveProgram,
        tomSecretsEnclavePolicySid,
        tomSecretsEnclavePolicyNextSid;

/// Why an attestation document, or a release to it, does not hold:
/// [reason] is one of `format`, `algorithm`, `root`, `chain`, `expired`,
/// `signature`, `stale`, `nonce`, `debug`, `pcr`, `recipient`.
final class TomSecretsNitroException implements Exception {
  /// A refusal for [reason] with [message].
  const TomSecretsNitroException(this.reason, this.message);

  /// The reason.
  final String reason;

  /// What is wrong.
  final String message;

  @override
  String toString() => 'TomSecretsNitroException($reason): $message';
}

/// The AWS Nitro Enclaves root certificate (G1, valid 2019 to 2049), as AWS
/// publishes it (`AWS_NitroEnclaves_Root-G1.zip`, docs: Verifying the root
/// of trust).
const String tomSecretsNitroRootPem = '''
-----BEGIN CERTIFICATE-----
MIICETCCAZagAwIBAgIRAPkxdWgbkK/hHUbMtOTn+FYwCgYIKoZIzj0EAwMwSTEL
MAkGA1UEBhMCVVMxDzANBgNVBAoMBkFtYXpvbjEMMAoGA1UECwwDQVdTMRswGQYD
VQQDDBJhd3Mubml0cm8tZW5jbGF2ZXMwHhcNMTkxMDI4MTMyODA1WhcNNDkxMDI4
MTQyODA1WjBJMQswCQYDVQQGEwJVUzEPMA0GA1UECgwGQW1hem9uMQwwCgYDVQQL
DANBV1MxGzAZBgNVBAMMEmF3cy5uaXRyby1lbmNsYXZlczB2MBAGByqGSM49AgEG
BSuBBAAiA2IABPwCVOumCMHzaHDimtqQvkY4MpJzbolL//Zy2YlES1BR5TSksfbb
48C8WBoyt7F2Bw7eEtaaP+ohG2bnUs990d0JX28TcPQXCEPZ3BABIeTPYwEoCWZE
h8l5YoQwTcU/9KNCMEAwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUkCW1DdkF
R+eWw5b6cp3PmanfS5YwDgYDVR0PAQH/BAQDAgGGMAoGCCqGSM49BAMDA2kAMGYC
MQCjfy+Rocm9Xue4YnwWmNJVA44fA0P5W2OpYow9OYCVRaEevL8uO1XYru5xtMPW
rfMCMQCi85sWBbJwKKXdS6BptQFuZbT73o/gBh1qUxl/nNr12UO8Yfwr6wPLb+6N
IwLz3/Y=
-----END CERTIFICATE-----
''';

/// The SHA-256 fingerprint of [tomSecretsNitroRootPem], as AWS publishes it.
const String tomSecretsNitroRootFingerprint =
    '641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b';

/// A verified attestation document.
final class TomSecretsNitroAttestation {
  TomSecretsNitroAttestation._({
    required this.moduleId,
    required this.timestamp,
    required this.pcrs,
    required this.certificate,
    required this.publicKey,
    required this.userData,
    required this.nonce,
  });

  /// The enclave's Nitro Secure Module (`i-...-enc...`).
  final String moduleId;

  /// When the module signed it.
  final DateTime timestamp;

  /// The platform configuration registers, by index (48 bytes each).
  final Map<int, Uint8List> pcrs;

  /// The leaf certificate (DER).
  final Uint8List certificate;

  /// The public key the enclave put in (a release is wrapped to it), or
  /// null.
  final Uint8List? publicKey;

  /// The user data the enclave put in, or null.
  final Uint8List? userData;

  /// The nonce the enclave put in, or null.
  final Uint8List? nonce;

  /// PCR [index] as lower-case hex, or null.
  String? pcrHex(int index) => switch (pcrs[index]) {
    final p? => _hex(p),
    null => null,
  };

  /// Whether PCR0, PCR1 and PCR2 (the image, the kernel and its boot, the
  /// application) are zero: a debug-mode enclave, whose memory and console
  /// the parent reads (AWS: debug mode zeroes these three).
  bool get debugMode => [
    for (var i = 0; i <= 2; i++) pcrs[i]?.every((b) => b == 0) ?? true,
  ].every((zero) => zero);
}

/// Checks the attestation document [document] at time [at]: its COSE_Sign1
/// (ES384) signed by its certificate, the chain from [root] (default the
/// AWS Nitro root) down to it valid at [at]; signed no longer than
/// [maxAge] before [at] (when given); carrying [nonce] (when given); every
/// PCR of [expectedPcrs] equal; not a debug-mode enclave unless
/// [allowDebug]. Answers the document; throws [TomSecretsNitroException].
TomSecretsNitroAttestation tomSecretsVerifyNitroAttestation(
  Uint8List document, {
  required DateTime at,
  String root = tomSecretsNitroRootPem,
  Duration? maxAge,
  Uint8List? nonce,
  Map<int, Uint8List> expectedPcrs = const {},
  bool allowDebug = false,
}) {
  final Object? cose;
  try {
    cose = _Cbor(document).read();
  } on Object {
    throw const TomSecretsNitroException('format', 'not CBOR');
  }
  final sign1 = cose is _Tagged ? cose.value : cose;
  if (sign1 is! List ||
      sign1.length != 4 ||
      sign1[0] is! Uint8List ||
      sign1[2] is! Uint8List ||
      sign1[3] is! Uint8List) {
    throw const TomSecretsNitroException('format', 'not a COSE_Sign1');
  }
  final protected = sign1[0] as Uint8List;
  final payload = sign1[2] as Uint8List;
  final signature = sign1[3] as Uint8List;
  Object? header;
  try {
    header = protected.isEmpty ? const {} : _Cbor(protected).read();
  } on Object {
    header = null;
  }
  if (header is! Map || header[1] != -35) {
    throw const TomSecretsNitroException(
      'algorithm',
      'the document is not signed with ES384',
    );
  }
  final Map<Object?, Object?> doc;
  try {
    doc = (_Cbor(payload).read() as Map).cast();
  } on Object {
    throw const TomSecretsNitroException('format', 'the payload is no map');
  }
  T field<T>(String name) {
    final v = doc[name];
    if (v is! T) {
      throw TomSecretsNitroException('format', 'the field $name');
    }
    return v;
  }

  final moduleId = field<String>('module_id');
  if (field<String>('digest') != 'SHA384') {
    throw const TomSecretsNitroException(
      'algorithm',
      'the digest is not SHA384',
    );
  }
  final timestamp = DateTime.fromMillisecondsSinceEpoch(
    field<int>('timestamp'),
    isUtc: true,
  );
  final pcrs = <int, Uint8List>{};
  for (final MapEntry(:key, :value) in field<Map>('pcrs').entries) {
    if (key is! int || value is! Uint8List) {
      throw const TomSecretsNitroException('format', 'the field pcrs');
    }
    pcrs[key] = value;
  }
  final leafDer = field<Uint8List>('certificate');
  final bundle = [
    for (final c in field<List>('cabundle'))
      if (c is Uint8List)
        c
      else
        throw const TomSecretsNitroException('format', 'the field cabundle'),
  ];
  Uint8List? optional(String name) {
    final v = doc[name];
    if (v == null) return null;
    if (v is! Uint8List) {
      throw TomSecretsNitroException('format', 'the field $name');
    }
    return v;
  }

  // The chain: the bundle starts at the pinned root and leads to the leaf.
  final rootDer = _pem(root);
  if (bundle.isEmpty || !_same(bundle.first, rootDer)) {
    throw const TomSecretsNitroException(
      'root',
      'the certificate bundle does not start at the AWS Nitro root',
    );
  }
  final List<TomSecretsCertificate> chain;
  try {
    chain = [
      for (final d in bundle) TomSecretsCertificate.parse(d),
      TomSecretsCertificate.parse(leafDer),
    ];
  } on FormatException catch (e) {
    throw TomSecretsNitroException('format', e.message);
  }
  for (var i = 0; i < chain.length; i++) {
    if (!chain[i].validAt(at)) {
      throw TomSecretsNitroException(
        'expired',
        'certificate $i of the chain is not valid at ${at.toIso8601String()}',
      );
    }
    final issuer = chain[i == 0 ? 0 : i - 1];
    if (!chain[i].signedBy(issuer)) {
      throw TomSecretsNitroException(
        'chain',
        'certificate $i is not signed by the one before it',
      );
    }
  }
  final toSign = _cborEncode(['Signature1', protected, Uint8List(0), payload]);
  if (!tomSecretsVerifyEcdsaRaw(chain.last.key, toSign, signature, sha: 384)) {
    throw const TomSecretsNitroException(
      'signature',
      'the document\'s signature does not hold',
    );
  }
  final attestation = TomSecretsNitroAttestation._(
    moduleId: moduleId,
    timestamp: timestamp,
    pcrs: pcrs,
    certificate: leafDer,
    publicKey: optional('public_key'),
    userData: optional('user_data'),
    nonce: optional('nonce'),
  );
  if (maxAge != null &&
      (timestamp.isAfter(at.add(const Duration(minutes: 1))) ||
          at.difference(timestamp) > maxAge)) {
    throw const TomSecretsNitroException(
      'stale',
      'the document was not signed just now',
    );
  }
  if (nonce != null && !_same(attestation.nonce ?? Uint8List(0), nonce)) {
    throw const TomSecretsNitroException(
      'nonce',
      'the document carries another nonce',
    );
  }
  if (attestation.debugMode && !allowDebug) {
    throw const TomSecretsNitroException(
      'debug',
      'a debug-mode enclave: its PCRs are zero and the parent reads its '
          'memory',
    );
  }
  if (tomSecretsNitroReleaseRefusal(attestation, expectedPcrs)
      case final why?) {
    throw TomSecretsNitroException('pcr', why);
  }
  return attestation;
}

/// When the module says it signed [document], read without any check (to
/// say how old a document is that does not verify, or to check a recorded
/// one at its own time); null when it cannot be read. Never a reason to
/// trust anything in it.
DateTime? tomSecretsNitroAttestationTimestamp(Uint8List document) {
  try {
    final cose = _Cbor(document).read();
    final sign1 = (cose is _Tagged ? cose.value : cose)! as List;
    final doc = _Cbor(sign1[2] as Uint8List).read()! as Map;
    return DateTime.fromMillisecondsSinceEpoch(
      doc['timestamp']! as int,
      isUtc: true,
    );
  } on Object {
    return null;
  }
}

/// The PCRs [document] says it was made with, read without any check, as
/// a PCR state (`pcr0:<hex> ...`, the non-zero ones and PCR0 to PCR2), so an
/// enclave can name what it is when a release is refused; null when it
/// cannot be read. Never a reason to trust anything in it.
String? tomSecretsNitroAttestationPcrState(Uint8List document) {
  try {
    final cose = _Cbor(document).read();
    final sign1 = (cose is _Tagged ? cose.value : cose)! as List;
    final doc = _Cbor(sign1[2] as Uint8List).read()! as Map;
    final pcrs = <int, List<int>>{
      for (final MapEntry(:key, :value) in (doc['pcrs']! as Map).entries)
        if (key is int &&
            value is Uint8List &&
            value.length == 48 &&
            (key <= 2 || value.any((b) => b != 0)))
          key: value,
    };
    return tomSecretsNitroPcrState(pcrs);
  } on Object {
    return null;
  }
}

/// Why a key release to [attestation] is refused under a policy naming
/// [expectedPcrs] (index → value), or null: every PCR named must be there
/// and equal, as KMS's `kms:RecipientAttestation:PCR<n>` conditions decide.
String? tomSecretsNitroReleaseRefusal(
  TomSecretsNitroAttestation attestation,
  Map<int, Uint8List> expectedPcrs,
) {
  for (final MapEntry(:key, :value) in expectedPcrs.entries) {
    final got = attestation.pcrs[key];
    if (got == null || !_same(got, value)) {
      return 'PCR$key is ${got == null ? 'missing' : _hex(got)}, the policy '
          'names ${_hex(value)}';
    }
  }
  return null;
}

/// Opens [ciphertextForRecipient], what KMS answers to a release to an
/// attested enclave (`CiphertextForRecipient`): a CMS ContentInfo with
/// EnvelopedData, the content key wrapped with RSAES-OAEP-SHA-256 to the
/// enclave's RSA key ([privateKey], whose public half the attestation
/// document carried), the content AES-256-CBC. Throws
/// [TomSecretsNitroException] (`recipient`).
Uint8List tomSecretsOpenNitroRecipientCiphertext(
  Uint8List ciphertextForRecipient,
  RSAPrivateKey privateKey,
) {
  try {
    final info = TomSecretsDer.at(ciphertextForRecipient, 0).children;
    if (info[0].oid != '1.2.840.113549.1.7.3') {
      throw const FormatException('no EnvelopedData');
    }
    final enveloped = info[1].children.first.children;
    // version, [originatorInfo], recipientInfos, encryptedContentInfo
    final rest = enveloped.where((e) => e.tag != 0xa0).toList();
    final recipients = rest[1].children;
    final encrypted = rest[2].children;
    Uint8List? contentKey;
    for (final r in recipients) {
      if (r.tag != 0x30) continue; // KeyTransRecipientInfo only
      final ktri = r.children;
      final algorithm = ktri[2].children;
      if (algorithm.first.oid != '1.2.840.113549.1.1.7') continue; // OAEP
      // KMS wraps with SHA-256 (RSAES_OAEP_SHA_256); the default (no
      // parameters) would be SHA-1, refused.
      final params = algorithm.length > 1 ? algorithm[1].children : const [];
      final hash = params.where((p) => p.tag == 0xa0).firstOrNull;
      if (hash == null ||
          hash.children.first.children.first.oid != '2.16.840.1.101.3.4.2.1') {
        throw const FormatException('the key is not wrapped with OAEP-SHA-256');
      }
      final oaep = OAEPEncoding.withSHA256(RSAEngine())
        ..init(false, PrivateKeyParameter<RSAPrivateKey>(privateKey));
      contentKey = oaep.process(ktri[3].value);
      break;
    }
    if (contentKey == null) {
      throw const FormatException('no RSAES-OAEP recipient');
    }
    final contentAlg = encrypted[1].children;
    if (contentAlg[0].oid != '2.16.840.1.101.3.4.1.42') {
      throw const FormatException('the content is not AES-256-CBC');
    }
    final iv = contentAlg[1].value;
    final body = encrypted[2].tag == 0x80
        ? encrypted[2].value
        : Uint8List.fromList([
            for (final part in encrypted[2].children) ...part.value,
          ]);
    final cipher =
        PaddedBlockCipherImpl(PKCS7Padding(), CBCBlockCipher(AESEngine()))
          ..init(
            false,
            PaddedBlockCipherParameters<CipherParameters, CipherParameters>(
              ParametersWithIV<KeyParameter>(KeyParameter(contentKey), iv),
              null,
            ),
          );
    final plain = cipher.process(body);
    contentKey.fillRange(0, contentKey.length, 0);
    return plain;
  } on Object catch (e) {
    throw TomSecretsNitroException(
      'recipient',
      'the release cannot be opened: ${e is FormatException ? e.message : e}',
    );
  }
}

// ---------------------------------------------------------------- helpers

Uint8List _pem(String pem) => base64.decode(
  pem.split('\n').where((l) => l.isNotEmpty && !l.startsWith('-----')).join(),
);

bool _same(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  var d = 0;
  for (var i = 0; i < a.length; i++) {
    d |= a[i] ^ b[i];
  }
  return d == 0;
}

String _hex(Uint8List b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

/// The SHA-256 fingerprint of a PEM certificate, lower-case hex.
String tomSecretsCertificateFingerprint(String pem) =>
    crypto.sha256.convert(_pem(pem)).toString();

/// A CBOR tag and its value.
final class _Tagged {
  _Tagged(this.tag, this.value);
  final int tag;
  final Object? value;
}

/// A CBOR reader of definite lengths (all a Nitro Secure Module writes).
final class _Cbor {
  _Cbor(this.b);
  final Uint8List b;
  int i = 0;

  int _arg(int info) {
    if (info < 24) return info;
    final n = switch (info) {
      24 => 1,
      25 => 2,
      26 => 4,
      27 => 8,
      _ => throw const FormatException('an indefinite or reserved length'),
    };
    if (i + n > b.length) throw const FormatException('truncated CBOR');
    var v = 0;
    for (var k = 0; k < n; k++) {
      v = (v << 8) | b[i + k];
    }
    i += n;
    return v;
  }

  Uint8List _bytes(int n) {
    if (n < 0 || i + n > b.length) throw const FormatException('truncated');
    final out = Uint8List.fromList(Uint8List.sublistView(b, i, i + n));
    i += n;
    return out;
  }

  Object? read() {
    if (i >= b.length) throw const FormatException('truncated CBOR');
    final first = b[i++];
    final major = first >> 5;
    final info = first & 0x1f;
    switch (major) {
      case 0:
        return _arg(info);
      case 1:
        return -1 - _arg(info);
      case 2:
        return _bytes(_arg(info));
      case 3:
        return utf8.decode(_bytes(_arg(info)));
      case 4:
        final n = _arg(info);
        return [for (var k = 0; k < n; k++) read()];
      case 5:
        final n = _arg(info);
        final map = <Object?, Object?>{};
        for (var k = 0; k < n; k++) {
          final key = read();
          map[key] = read();
        }
        return map;
      case 6:
        return _Tagged(_arg(info), read());
      default:
        return switch (info) {
          20 => false,
          21 => true,
          22 || 23 => null,
          _ => throw const FormatException('an unsupported simple value'),
        };
    }
  }
}

/// CBOR of [value] (strings, byte strings, lists): the Sig_structure.
Uint8List _cborEncode(Object? value) {
  final out = BytesBuilder();
  void head(int major, int n) {
    if (n < 24) {
      out.addByte((major << 5) | n);
    } else if (n < 0x100) {
      out
        ..addByte((major << 5) | 24)
        ..addByte(n);
    } else if (n < 0x10000) {
      out
        ..addByte((major << 5) | 25)
        ..add([n >> 8, n & 0xff]);
    } else {
      out
        ..addByte((major << 5) | 26)
        ..add([n >> 24 & 0xff, n >> 16 & 0xff, n >> 8 & 0xff, n & 0xff]);
    }
  }

  void write(Object? v) {
    switch (v) {
      case Uint8List():
        head(2, v.length);
        out.add(v);
      case String():
        final bytes = utf8.encode(v);
        head(3, bytes.length);
        out.add(bytes);
      case List():
        head(4, v.length);
        v.forEach(write);
      default:
        throw ArgumentError('not encodable: $v');
    }
  }

  write(value);
  return out.toBytes();
}
