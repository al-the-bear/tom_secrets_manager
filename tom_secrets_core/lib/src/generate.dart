// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Entries whose value is generated inside the service (protocol.md
/// 5.10, the client request `generate`): a program names where the entry
/// goes and what kind of secret it is, and receives only the reference and,
/// for a key pair, its public half. The secret part never leaves the vault
/// in the answer; the program reads it later with `get` / `getFile`, decided
/// by its grants as any value is.
///
/// - **The kinds** ([TomSecretsGenerationKind]): a password, random bytes,
///   an Ed25519, RSA or EC key pair, an SSH key, an OpenPGP key, an Android
///   keystore, a self-signed X.509 certificate.
/// - **Where the value goes.** A password, random bytes and a key pair's
///   private key (PKCS#8 PEM) are the entry's `Password`, so `get` and
///   `tsm run --map` serve them; a key pair's public key (SPKI PEM) is the
///   plain field `PublicKey`. An SSH key, a PGP key and a certificate are
///   the typed entries (`ssh-key`, `pgp-key`, `certificate`); an Android
///   keystore is a `certificate` entry holding the PKCS#12 keystore, its
///   password in `Password`, its alias in `KeyAlias`.
/// - **The record** `tsm.generated` (plain JSON: kind, parameters, purpose,
///   time; never a value) says how the value was made, so it can be made
///   again (`replace`).
/// - **Replacing** keeps the entry as it was in its history: the previous
///   value stays readable there.
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:basic_utils/basic_utils.dart' as bu;
import 'package:cryptography/cryptography.dart' as cg;
import 'package:tom_kdbx_store/tom_kdbx_store.dart';

import 'certificate.dart';
import 'mapping.dart';
import 'password_generator.dart';
import 'pgp_key.dart';
import 'primary.dart';
import 'releases.dart' show tomSecretsNewReleaseKey;
import 'ssh_key.dart';
import 'store.dart';

/// The field holding what made a generated entry's value: plain JSON
/// `{kind, params, purpose, at}`, never a value.
const KdbxKey tomSecretsGeneratedField = KdbxKey('tsm.generated');

/// The plain field holding a generated key pair's public key (SPKI PEM).
const KdbxKey tomSecretsPublicKeyField = KdbxKey('PublicKey');

/// The plain field holding a generated Android keystore's key alias.
const KdbxKey tomSecretsKeyAliasField = KdbxKey('KeyAlias');

/// The attachment holding a generated SSH key's private key, by algorithm.
String tomSecretsSshAttachmentOf(TomSecretsSshKeyAlgorithm algorithm) =>
    algorithm == TomSecretsSshKeyAlgorithm.rsa ? 'id_rsa' : 'id_ed25519';

/// The longest purpose a generation names (UTF-8 bytes).
const int tomSecretsMaxPurposeBytes = 512;

/// What kind of secret `generate` makes (protocol.md 5.10).
enum TomSecretsGenerationKind {
  /// A password: `length` (8–1024, default 32), `alphabet` (the classes
  /// `lower`, `upper`, `digits`, `symbols`; default all four),
  /// `excludeAmbiguous` (default false).
  password('password'),

  /// Random bytes: `bytes` (16–1024, default 32), `encoding` (`base64`, the
  /// default, `base64url` without padding, `hex`).
  random('random'),

  /// An Ed25519 key pair.
  ed25519('ed25519'),

  /// An RSA key pair: `bits` (2048, 3072, 4096 — the default — or 8192).
  rsa('rsa'),

  /// An EC key pair: `curve` (`P-256`, the default, `P-384`, `P-521`).
  ec('ec'),

  /// An SSH key: `algorithm` (`ed25519`, the default, or `rsa`), `bits`
  /// (RSA: 3072 or 4096, the default), `comment` (default the title).
  ssh('ssh'),

  /// An OpenPGP key: `userId` (required, `Name <mail>`), `algorithm` (`ecc`,
  /// the default, or `rsa`), `expiresDays` (0, the default, never).
  pgp('pgp'),

  /// An Android keystore (PKCS#12) holding an RSA key and its self-signed
  /// certificate: `alias` (default `upload`), `validityYears` (1–100,
  /// default 25), `dname` (`CN=...,O=...`; default `CN=<title>`), `bits`
  /// (2048, 3072, 4096 — the default).
  androidKeystore('android-keystore'),

  /// A self-signed X.509 certificate with its key: `subject` (the common
  /// name, default the title), `sans` (default the subject),
  /// `validityDays` (1–36500, default 365), `algorithm` (`ec`, P-384, the
  /// default, or `rsa`, 4096).
  x509SelfSigned('x509-self-signed'),

  /// A release key (protocol.md 6.31): the approver-key pair (Ed25519 and
  /// ML-DSA-65) a release pipeline signs its release statements with, kept
  /// in the entry as `tsm release sign --key-ref` reads it; no parameters.
  releaseKey('release-key');

  const TomSecretsGenerationKind(this.wireName);

  /// The kind's name on the wire.
  final String wireName;

  /// The kind named [name], or null.
  static TomSecretsGenerationKind? of(String name) =>
      values.where((k) => k.wireName == name).firstOrNull;
}

/// A generation that cannot be made: [reason] is the wire's
/// (`kind`, `params`, `path`, `dimensions`, `conflict`).
final class TomSecretsGenerationException implements Exception {
  /// A refusal for [reason] described by [message].
  const TomSecretsGenerationException(this.reason, this.message);

  /// Why, as the wire names it.
  final String reason;

  /// What is wrong, in words.
  final String message;

  @override
  String toString() => 'TomSecretsGenerationException($reason): $message';
}

/// A checked generation request: the [kind] and its parameters with the
/// defaults filled in ([params], what `tsm.generated` records).
final class TomSecretsGenerationSpec {
  TomSecretsGenerationSpec._(this.kind, Map<String, Object?> params)
    : params = Map.unmodifiable(params);

  /// [kind] with [params] (protocol.md 5.10), checked; [title] (the entry's)
  /// fills the defaults that name it. Throws [TomSecretsGenerationException]
  /// (`kind`, `params`).
  factory TomSecretsGenerationSpec.parse(
    String kind,
    Map<String, Object?> params, {
    required String title,
  }) {
    final k = TomSecretsGenerationKind.of(kind);
    if (k == null) {
      throw TomSecretsGenerationException(
        'kind',
        'no kind $kind (${TomSecretsGenerationKind.values.map((k) => k.wireName).join(', ')})',
      );
    }
    final p = _Params(k, params);
    final Map<String, Object?> out;
    switch (k) {
      case TomSecretsGenerationKind.password:
        final alphabet = p.list(
          'alphabet',
          const ['lower', 'upper', 'digits', 'symbols'],
          allowed: {for (final c in TomSecretsCharacterClass.values) c.name},
        );
        final length = p.integer('length', 32, min: 8, max: 1024);
        if (alphabet.isEmpty || length < alphabet.toSet().length) {
          throw const TomSecretsGenerationException(
            'params',
            'alphabet names at least one class, length at least one per class',
          );
        }
        out = {
          'length': length,
          'alphabet': alphabet.toSet().toList(),
          'excludeAmbiguous': p.boolean('excludeAmbiguous', false),
        };
      case TomSecretsGenerationKind.random:
        out = {
          'bytes': p.integer('bytes', 32, min: 16, max: 1024),
          'encoding': p.choice('encoding', 'base64', const [
            'base64',
            'base64url',
            'hex',
          ]),
        };
      case TomSecretsGenerationKind.ed25519:
        out = {};
      case TomSecretsGenerationKind.rsa:
        out = {
          'bits': p.oneOf('bits', 4096, const [2048, 3072, 4096, 8192]),
        };
      case TomSecretsGenerationKind.ec:
        out = {
          'curve': p.choice('curve', 'P-256', const [
            'P-256',
            'P-384',
            'P-521',
          ]),
        };
      case TomSecretsGenerationKind.ssh:
        final algorithm = p.choice('algorithm', 'ed25519', const [
          'ed25519',
          'rsa',
        ]);
        out = {
          'algorithm': algorithm,
          if (algorithm == 'rsa')
            'bits': p.oneOf('bits', 4096, const [3072, 4096]),
          'comment': p.text('comment', title, max: 256),
        };
      case TomSecretsGenerationKind.pgp:
        final userId = p.text('userId', null, max: 256);
        if (userId.trim().isEmpty) {
          throw const TomSecretsGenerationException(
            'params',
            'a PGP key names its userId',
          );
        }
        out = {
          'userId': userId,
          'algorithm': p.choice('algorithm', 'ecc', const ['ecc', 'rsa']),
          'expiresDays': p.integer('expiresDays', 0, min: 0, max: 36500),
        };
      case TomSecretsGenerationKind.androidKeystore:
        final dname = p.text('dname', 'CN=$title', max: 512);
        _distinguishedName(dname); // checked here, used when made
        out = {
          'alias': p.text('alias', 'upload', max: 64, pattern: _alias),
          'validityYears': p.integer('validityYears', 25, min: 1, max: 100),
          'dname': dname,
          'bits': p.oneOf('bits', 4096, const [2048, 3072, 4096]),
        };
      case TomSecretsGenerationKind.releaseKey:
        out = {};
      case TomSecretsGenerationKind.x509SelfSigned:
        final subject = p.text('subject', title, max: 256);
        if (subject.trim().isEmpty) {
          throw const TomSecretsGenerationException(
            'params',
            'a certificate names its subject',
          );
        }
        out = {
          'subject': subject,
          'sans': p.list('sans', [subject]),
          'validityDays': p.integer('validityDays', 365, min: 1, max: 36500),
          'algorithm': p.choice('algorithm', 'ec', const ['ec', 'rsa']),
        };
    }
    p.noOthers();
    return TomSecretsGenerationSpec._(k, out);
  }

  /// The kind.
  final TomSecretsGenerationKind kind;

  /// The parameters, defaults filled in.
  final Map<String, Object?> params;
}

final RegExp _alias = RegExp(r'^[A-Za-z0-9._-]{1,64}$');

/// The parameters of one kind, read and checked.
final class _Params {
  _Params(this.kind, this.raw);

  final TomSecretsGenerationKind kind;
  final Map<String, Object?> raw;
  final Set<String> _read = {};

  Never _bad(String name, String what) => throw TomSecretsGenerationException(
    'params',
    '${kind.wireName}: $name $what',
  );

  int integer(String name, int fallback, {required int min, required int max}) {
    _read.add(name);
    final v = raw[name];
    if (v == null) return fallback;
    if (v is! int || v < min || v > max) _bad(name, 'is $min..$max');
    return v;
  }

  int oneOf(String name, int fallback, List<int> allowed) {
    _read.add(name);
    final v = raw[name];
    if (v == null) return fallback;
    if (v is! int || !allowed.contains(v)) {
      _bad(name, 'is ${allowed.join('|')}');
    }
    return v;
  }

  bool boolean(String name, bool fallback) {
    _read.add(name);
    final v = raw[name];
    if (v == null) return fallback;
    if (v is! bool) _bad(name, 'is true or false');
    return v;
  }

  String choice(String name, String fallback, List<String> allowed) {
    _read.add(name);
    final v = raw[name];
    if (v == null) return fallback;
    if (v is! String || !allowed.contains(v)) {
      _bad(name, 'is ${allowed.join('|')}');
    }
    return v;
  }

  String text(String name, String? fallback, {int max = 256, RegExp? pattern}) {
    _read.add(name);
    final v = raw[name] ?? fallback;
    if (v == null) _bad(name, 'is required');
    if (v is! String ||
        utf8.encode(v).length > max ||
        v.contains('\n') ||
        (pattern != null && !pattern.hasMatch(v))) {
      _bad(name, 'is a line of at most $max bytes');
    }
    return v;
  }

  List<String> list(
    String name,
    List<String> fallback, {
    Set<String>? allowed,
  }) {
    _read.add(name);
    final v = raw[name];
    if (v == null) return fallback;
    if (v is! List ||
        v.length > 64 ||
        v.any(
          (e) =>
              e is! String ||
              e.isEmpty ||
              e.length > 253 ||
              (allowed != null && !allowed.contains(e)),
        )) {
      _bad(name, 'is a list of ${allowed?.join('|') ?? 'names'}');
    }
    return v.cast<String>();
  }

  void noOthers() {
    final others = raw.keys.where((k) => !_read.contains(k)).toList();
    if (others.isNotEmpty) _bad(others.first, 'is no parameter of this kind');
  }
}

/// The attributes a distinguished name may name (`CN=...,O=...`).
const List<String> _dnAttributes = ['CN', 'OU', 'O', 'L', 'ST', 'C'];

/// [dname] (`CN=App, O=Acme, C=DE`) as the subject map, CN required.
Map<String, String> _distinguishedName(String dname) {
  final out = <String, String>{};
  for (final part in dname.split(',')) {
    final eq = part.indexOf('=');
    final key = eq < 0 ? '' : part.substring(0, eq).trim().toUpperCase();
    final value = eq < 0 ? '' : part.substring(eq + 1).trim();
    if (!_dnAttributes.contains(key) || value.isEmpty || out.containsKey(key)) {
      throw TomSecretsGenerationException(
        'params',
        'android-keystore: dname names ${_dnAttributes.join(', ')} once each',
      );
    }
    out[key] = value;
  }
  if (!out.containsKey('CN')) {
    throw const TomSecretsGenerationException(
      'params',
      'android-keystore: dname names CN',
    );
  }
  return out;
}

/// The public half of a generated key pair.
final class TomSecretsPublicPart {
  /// [value] written in [format].
  const TomSecretsPublicPart(this.format, this.value);

  /// `spki-pem` (a key pair), `tsm-release-key` (a release key's `{keyId,
  /// key}` as `tsm release keys add --public` takes it), `openssh` (an SSH
  /// key's `authorized_keys` line), `pgp` (the armoured public key),
  /// `x509-pem` (a certificate).
  final String format;

  /// The public half as text.
  final String value;

  /// As the wire writes it.
  Map<String, Object?> toJson() => {'format': format, 'value': value};
}

/// A generated value before it is written: [write] puts it into an entry,
/// [public] is what may be answered. Made outside the vault (key generation
/// takes time); written in one change of the entry.
final class TomSecretsGeneratedMaterial {
  TomSecretsGeneratedMaterial._(this.spec, this.public, this._write);

  /// What was asked for.
  final TomSecretsGenerationSpec spec;

  /// The public half, for a key pair; null for a password or random bytes.
  final TomSecretsPublicPart? public;

  final void Function(KdbxEntry entry) _write;

  /// Writes the value into [entry] as one change (its previous state to its
  /// history): the fields a generation owns are cleared first, then the new
  /// value written, then `tsm.generated` with [purpose] and [now].
  void write(KdbxEntry entry, {required String purpose, DateTime? now}) {
    entry.modify(() {
      for (final name in [...entry.binaryEntries.map((e) => e.key.key)]) {
        entry.removeBinary(KdbxKey(name));
      }
      for (final key in const [
        TomSecretsEntryFields.type,
        tomSecretsPublicKeyField,
        tomSecretsKeyAliasField,
        KdbxKey('KeeAgent.settings'),
      ]) {
        entry.removeString(key);
      }
      entry.setString(KdbxKeyCommon.PASSWORD, ProtectedValue.fromString(''));
      entry.times.expires.set(false);
      _write(entry);
      entry.setString(
        tomSecretsGeneratedField,
        PlainValue(
          jsonEncode({
            'kind': spec.kind.wireName,
            'params': spec.params,
            'purpose': purpose,
            'at': (now ?? DateTime.now()).toUtc().toIso8601String(),
          }),
        ),
      );
    });
  }
}

/// Makes the value [spec] asks for, not yet in a vault; [title] is the
/// entry's (the SSH key's comment by default).
Future<TomSecretsGeneratedMaterial> tomSecretsGenerateMaterial(
  TomSecretsGenerationSpec spec, {
  DateTime? now,
  Random? random,
}) async {
  final rng = random ?? Random.secure();
  final p = spec.params;
  void password(KdbxEntry e, String text) =>
      e.setString(KdbxKeyCommon.PASSWORD, ProtectedValue.fromString(text));
  switch (spec.kind) {
    case TomSecretsGenerationKind.password:
      final text = TomSecretsPasswordGenerator(random: rng).generate(
        TomSecretsPasswordPolicy(
          length: p['length']! as int,
          classes: {
            for (final name in p['alphabet']! as List)
              TomSecretsCharacterClass.values.byName(name as String),
          },
          excludeAmbiguous: p['excludeAmbiguous']! as bool,
        ),
      );
      return TomSecretsGeneratedMaterial._(
        spec,
        null,
        (e) => password(e, text),
      );
    case TomSecretsGenerationKind.random:
      final bytes = Uint8List.fromList([
        for (var i = 0; i < (p['bytes']! as int); i++) rng.nextInt(256),
      ]);
      final text = switch (p['encoding']) {
        'hex' => [
          for (final b in bytes) b.toRadixString(16).padLeft(2, '0'),
        ].join(),
        'base64url' => base64Url.encode(bytes).replaceAll('=', ''),
        _ => base64.encode(bytes),
      };
      bytes.fillRange(0, bytes.length, 0);
      return TomSecretsGeneratedMaterial._(
        spec,
        null,
        (e) => password(e, text),
      );
    case TomSecretsGenerationKind.ed25519:
      final seed = Uint8List.fromList(
        List.generate(32, (_) => rng.nextInt(256)),
      );
      final pair = await cg.Ed25519().newKeyPairFromSeed(seed);
      final publicKey = (await pair.extractPublicKey()).bytes;
      final privatePem = _pem('PRIVATE KEY', [
        ..._hex('302e020100300506032b657004220420'),
        ...seed,
      ]);
      seed.fillRange(0, seed.length, 0);
      final publicPem = _pem('PUBLIC KEY', [
        ..._hex('302a300506032b6570032100'),
        ...publicKey,
      ]);
      return _keyPair(spec, privatePem, publicPem);
    case TomSecretsGenerationKind.rsa:
      final pair = bu.CryptoUtils.generateRSAKeyPair(
        keySize: p['bits']! as int,
      );
      return _keyPair(
        spec,
        bu.CryptoUtils.encodeRSAPrivateKeyToPem(
          pair.privateKey as bu.RSAPrivateKey,
        ),
        bu.CryptoUtils.encodeRSAPublicKeyToPem(
          pair.publicKey as bu.RSAPublicKey,
        ),
      );
    case TomSecretsGenerationKind.ec:
      final (curveName, curveOid) = switch (p['curve']) {
        'P-384' => ('secp384r1', '06052b81040022'),
        'P-521' => ('secp521r1', '06052b81040023'),
        _ => ('prime256v1', '06082a8648ce3d030107'),
      };
      final pair = bu.CryptoUtils.generateEcKeyPair(curve: curveName);
      final sec1 = _pemBody(
        bu.CryptoUtils.encodeEcPrivateKeyToPem(
          pair.privateKey as bu.ECPrivateKey,
        ),
      );
      // PKCS#8: the SEC 1 key under the ecPublicKey algorithm and its curve,
      // what JOSE libraries and OpenSSL read.
      final privatePem = _pem(
        'PRIVATE KEY',
        _der(0x30, [
          ..._hex('020100'),
          ..._der(0x30, [..._hex('06072a8648ce3d0201'), ..._hex(curveOid)]),
          ..._der(0x04, sec1),
        ]),
      );
      sec1.fillRange(0, sec1.length, 0);
      return _keyPair(
        spec,
        privatePem,
        bu.CryptoUtils.encodeEcPublicKeyToPem(pair.publicKey as bu.ECPublicKey),
      );
    case TomSecretsGenerationKind.ssh:
      final algorithm = p['algorithm'] == 'rsa'
          ? TomSecretsSshKeyAlgorithm.rsa
          : TomSecretsSshKeyAlgorithm.ed25519;
      final key = await tomSecretsGenerateSshKey(
        algorithm: algorithm,
        comment: p['comment']! as String,
        rsaBits: (p['bits'] as int?) ?? 4096,
        random: rng,
      );
      return TomSecretsGeneratedMaterial._(
        spec,
        TomSecretsPublicPart('openssh', key.info.publicKey!),
        (e) => tomSecretsWriteSshKey(
          e,
          attachmentName: tomSecretsSshAttachmentOf(algorithm),
          privateKey: key.privateKey,
        ),
      );
    case TomSecretsGenerationKind.pgp:
      final days = p['expiresDays']! as int;
      final key = tomSecretsGeneratePgpKey(
        userId: p['userId']! as String,
        algorithm: p['algorithm'] == 'rsa'
            ? TomSecretsPgpKeyAlgorithm.rsa
            : TomSecretsPgpKeyAlgorithm.ecdsaP384,
        expiresAfter: days == 0 ? null : Duration(days: days),
        now: now,
      );
      return TomSecretsGeneratedMaterial._(
        spec,
        TomSecretsPublicPart('pgp', key.publicArmored),
        (e) => tomSecretsWritePgpKey(
          e,
          privateArmored: key.privateArmored,
          publicArmored: key.publicArmored,
          passphrase: key.passphrase,
        ),
      );
    case TomSecretsGenerationKind.androidKeystore:
      final dname = _distinguishedName(p['dname']! as String);
      final cert = tomSecretsGenerateCertificate(
        commonName: dname['CN']!,
        distinguishedName: dname,
        days: (p['validityYears']! as int) * 365,
        algorithm: TomSecretsCertificateAlgorithm.rsa,
        rsaBits: p['bits']! as int,
        now: now,
      );
      final storePassword = TomSecretsPasswordGenerator(random: rng).generate(
        TomSecretsPasswordPolicy(
          length: 32,
          classes: {
            TomSecretsCharacterClass.lower,
            TomSecretsCharacterClass.upper,
            TomSecretsCharacterClass.digits,
          },
        ),
      );
      final alias = p['alias']! as String;
      // PKCS#12 with 3DES and an HMAC over SHA-1: what keytool, Gradle's
      // signing config (storeType pkcs12) and OpenSSL 3 read without a
      // legacy provider (RC2, basic_utils' default for certificates, needs
      // one; its SHA-256 MAC fails keytool's integrity check).
      final keystore = bu.Pkcs12Utils.generatePkcs12(
        cert.privateKeyPem,
        [cert.certificatePem],
        password: storePassword,
        keyPbe: 'PBE-SHA1-3DES',
        certPbe: 'PBE-SHA1-3DES',
        digestAlgorithm: 'SHA-1',
        friendlyName: alias,
      );
      final notAfter = cert.info.notAfter;
      return TomSecretsGeneratedMaterial._(
        spec,
        TomSecretsPublicPart('x509-pem', cert.certificatePem),
        (e) {
          tomSecretsWriteCertificate(
            e,
            pkcs12: keystore,
            passphrase: storePassword,
          );
          e.setString(tomSecretsKeyAliasField, PlainValue(alias));
          e.times.expires.set(true);
          e.times.expiryTime.set(notAfter);
        },
      );
    case TomSecretsGenerationKind.releaseKey:
      final made = await tomSecretsNewReleaseKey(random: random);
      final secret = jsonEncode(made);
      final public = jsonEncode({
        'keyId': made['keyId'],
        'key': made['publicKey'],
      });
      return TomSecretsGeneratedMaterial._(
        spec,
        TomSecretsPublicPart('tsm-release-key', public),
        (e) {
          password(e, secret);
          e.setString(tomSecretsPublicKeyField, PlainValue(public));
        },
      );
    case TomSecretsGenerationKind.x509SelfSigned:
      final cert = tomSecretsGenerateCertificate(
        commonName: p['subject']! as String,
        subjectAlternativeNames: (p['sans']! as List).cast<String>(),
        days: p['validityDays']! as int,
        algorithm: p['algorithm'] == 'rsa'
            ? TomSecretsCertificateAlgorithm.rsa
            : TomSecretsCertificateAlgorithm.ecdsaP384,
        now: now,
      );
      return TomSecretsGeneratedMaterial._(
        spec,
        TomSecretsPublicPart('x509-pem', cert.certificatePem),
        (e) => tomSecretsWriteCertificate(
          e,
          certificatePem: cert.certificatePem,
          privateKeyPem: cert.privateKeyPem,
        ),
      );
  }
}

TomSecretsGeneratedMaterial _keyPair(
  TomSecretsGenerationSpec spec,
  String privatePem,
  String publicPem,
) => TomSecretsGeneratedMaterial._(
  spec,
  TomSecretsPublicPart('spki-pem', publicPem),
  (e) {
    e.setString(KdbxKeyCommon.PASSWORD, ProtectedValue.fromString(privatePem));
    e.setString(tomSecretsPublicKeyField, PlainValue(publicPem));
  },
);

List<int> _hex(String hex) => [
  for (var i = 0; i < hex.length; i += 2)
    int.parse(hex.substring(i, i + 2), radix: 16),
];

/// A DER value of [tag] holding [content].
List<int> _der(int tag, List<int> content) {
  final n = content.length;
  final length = n < 0x80
      ? [n]
      : n < 0x100
      ? [0x81, n]
      : [0x82, n >> 8, n & 0xff];
  return [tag, ...length, ...content];
}

String _pem(String label, List<int> der) {
  final text = base64.encode(der);
  final lines = [
    for (var i = 0; i < text.length; i += 64)
      text.substring(i, min(i + 64, text.length)),
  ];
  return '-----BEGIN $label-----\n${lines.join('\n')}\n-----END $label-----\n';
}

Uint8List _pemBody(String pem) =>
    base64.decode(pem.split('\n').where((l) => !l.startsWith('-----')).join());

/// Where a generation goes in a vault: the logical [path] (groups, then the
/// title) under [dimensions] (an overlay of those values; empty: the shared
/// entry).
final class TomSecretsGenerationTarget {
  /// [path] in [store] bound to [dimensions].
  TomSecretsGenerationTarget({
    required this.store,
    required List<String> path,
    Map<String, String> dimensions = const {},
  }) : path = List.unmodifiable(path),
       dimensions = Map.unmodifiable(dimensions);

  /// The store name.
  final String store;

  /// The groups below the root group, then the entry's title.
  final List<String> path;

  /// The dimension values the entry is the overlay of.
  final Map<String, String> dimensions;

  /// The entry's title.
  String get title => path.last;
}

/// What a generation wrote.
final class TomSecretsGenerationWrite {
  const TomSecretsGenerationWrite._(this.uuid, {required this.replaced});

  /// The entry's UUID, 32 lower-case hex digits.
  final String uuid;

  /// Whether an existing entry's value was replaced (the old one is in its
  /// history).
  final bool replaced;
}

/// The entry [target] names in [file] (the store named [target]'s store),
/// or null: an entry of that logical path whose overlay bindings are
/// exactly [target]'s dimensions (less those the file itself binds).
KdbxEntry? tomSecretsGenerationEntryOf(
  KdbxFile file,
  TomSecretsGenerationTarget target,
) {
  final store = TomSecretsStore.fromFile(file, name: target.store);
  final overlay = _overlayOf(store, target);
  for (final e in store.entries) {
    if (e.hasPath(target.path) && _sameMap(e.overlayBindings, overlay)) {
      return e.entry;
    }
  }
  return null;
}

/// The bindings of [target] that need an overlay: those the file does not
/// bind itself; one it binds to another value cannot be made.
Map<String, String> _overlayOf(
  TomSecretsStore store,
  TomSecretsGenerationTarget target,
) {
  final overlay = <String, String>{};
  for (final MapEntry(key: d, value: v) in target.dimensions.entries) {
    final bound = store.metadata.binding[d];
    if (bound == v) continue;
    if (bound != null) {
      throw TomSecretsGenerationException(
        'dimensions',
        '${target.store} is bound to $d:$bound, not $d:$v',
      );
    }
    overlay[d] = v;
  }
  return overlay;
}

bool _sameMap(Map<String, String> a, Map<String, String> b) =>
    a.length == b.length && a.entries.every((e) => b[e.key] == e.value);

/// Checks [target]'s path: at least a title, no empty segment, no reserved
/// name (`tsm.`, `@`), never the product's own groups. Throws
/// [TomSecretsGenerationException] (`path`).
void tomSecretsCheckGenerationPath(TomSecretsGenerationTarget target) {
  final path = target.path;
  if (path.isEmpty || path.length > 32) {
    throw const TomSecretsGenerationException(
      'path',
      'the reference names the entry by its groups and title',
    );
  }
  for (final s in path) {
    if (s.isEmpty ||
        utf8.encode(s).length > 256 ||
        tomSecretsIsReservedName(s) ||
        s == tomSecretsProductGroup ||
        s == tomSecretsGrantsGroup ||
        s == tomSecretsSharingGroup) {
      throw TomSecretsGenerationException(
        'path',
        '"$s" is no group or title a generation may write',
      );
    }
  }
}

/// Writes [material] at [target] in [file]: into the entry there when
/// [replace] (its previous value to its history), else a new entry at the
/// root placement (`@<dimension>:<value>` groups, sorted by dimension, then
/// the groups, then the title). An entry there without [replace] is
/// `conflict`. Throws [TomSecretsGenerationException].
TomSecretsGenerationWrite tomSecretsWriteGenerated(
  KdbxFile file,
  TomSecretsGenerationTarget target,
  TomSecretsGeneratedMaterial material, {
  required String purpose,
  bool replace = false,
  DateTime? now,
}) {
  tomSecretsCheckGenerationPath(target);
  final existing = tomSecretsGenerationEntryOf(file, target);
  if (existing != null) {
    if (!replace) {
      throw TomSecretsGenerationException(
        'conflict',
        '${target.store}/${target.path.join('/')} exists (replace: true '
            'makes a new value, the old one kept in its history)',
      );
    }
    material.write(existing, purpose: purpose, now: now);
    return TomSecretsGenerationWrite._(
      tomSecretsUuidHex(existing.uuid),
      replaced: true,
    );
  }
  final entry = tomSecretsCreateEntryAt(file, target);
  material.write(entry, purpose: purpose, now: now);
  return TomSecretsGenerationWrite._(
    tomSecretsUuidHex(entry.uuid),
    replaced: false,
  );
}

/// A new entry titled [target]'s title at its root placement in [file]:
/// `@<dimension>:<value>` groups for the dimensions the file does not bind
/// (sorted by dimension), then the groups, then the entry; groups that are
/// there are used. Throws [TomSecretsGenerationException] (`dimensions`)
/// for a dimension the file binds to another value.
KdbxEntry tomSecretsCreateEntryAt(
  KdbxFile file,
  TomSecretsGenerationTarget target,
) {
  final store = TomSecretsStore.fromFile(file, name: target.store);
  final overlay = _overlayOf(store, target);
  var group = file.body.rootGroup;
  for (final name in [
    for (final d in (overlay.keys.toList()..sort()))
      '$tomSecretsOverlayPrefix$d:${overlay[d]}',
    ...target.path.sublist(0, target.path.length - 1),
  ]) {
    group =
        group.groups.where((g) => g.name.get() == name).firstOrNull ??
        file.createGroup(parent: group, name: name);
  }
  final entry = KdbxEntry.create(file, group);
  entry.setString(KdbxKeyCommon.TITLE, PlainValue(target.title));
  group.addEntry(entry);
  return entry;
}
