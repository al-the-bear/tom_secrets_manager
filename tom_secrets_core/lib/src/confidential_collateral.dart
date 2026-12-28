// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A confidential VM's platform against AMD's and Intel's current
/// collateral (security.md, A confidential VM (M2); protocol.md 6.11): what
/// an approver checks after the evidence itself held
/// (`confidential_attestation.dart`), before it releases a slot key.
///
/// - **SEV-SNP:** the report's TCB at least the minimum the approvers set
///   per server ([TomSecretsConfidentialTcbPolicy.minimumTcb]), and AMD's
///   revocation list of the product (`/vcek/v1/<product>/crl`, signed by
///   the ARK) revoking neither the ASK nor the VCEK.
/// - **TDX:** Intel's PCS collateral: the PCK revocation list (signed by
///   the PCK certificate's CA) and the root CA's (signed by the root), the
///   TCB info of the platform's FMSPC and the TD Quoting Enclave's
///   identity, each signed by Intel's TCB signing key under the root. The
///   TCB status is computed as Intel's quote verification computes it: the
///   first TCB level the PCK certificate's SGX components and PCESVN and
///   the TDX module's TEE_TCB_SVN reach, the TDX module's identity and its
///   level, the Quoting Enclave's identity and its level; the worst of
///   them is the status ([tomSecretsTdxTcbStatuses]).
///
/// A revoked key or a `Revoked` status is refused (`revoked`), a TCB below
/// the minimum or a status the approvers do not accept (`tcb`). Collateral
/// that could not be had, or that does not hold (not signed, not current,
/// another platform's), is named in [TomSecretsConfidentialTcb.unavailable]
/// and refuses the release only when the approvers require it
/// ([TomSecretsConfidentialTcbPolicy.requireCollateral], `collateral`).
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import 'confidential_attestation.dart';
import 'x509.dart';

/// Intel's TCB statuses, the best first, `Revoked` the worst.
const List<String> tomSecretsTdxTcbStatuses = [
  'UpToDate',
  'SWHardeningNeeded',
  'ConfigurationNeeded',
  'ConfigurationAndSWHardeningNeeded',
  'OutOfDate',
  'OutOfDateConfigurationNeeded',
  'Revoked',
];

/// The SEV-SNP TCB components a minimum may name: boot loader, TEE, SNP
/// firmware, microcode, and on Turin the FMC.
const List<String> tomSecretsSevSnpTcbComponents = [
  'bl',
  'tee',
  'snp',
  'ucode',
  'fmc',
];

/// What the approvers of a server accept of its platform, kept with its
/// expectation (`tcb`).
final class TomSecretsConfidentialTcbPolicy {
  /// A policy. Throws [ArgumentError] for a component or status that is
  /// none.
  TomSecretsConfidentialTcbPolicy({
    Map<String, int> minimumTcb = const {},
    List<String> acceptedStatuses = const [],
    this.requireCollateral = false,
  }) : minimumTcb = Map.unmodifiable(minimumTcb),
       acceptedStatuses = List.unmodifiable(acceptedStatuses) {
    for (final MapEntry(:key, :value) in minimumTcb.entries) {
      if (!tomSecretsSevSnpTcbComponents.contains(key)) {
        throw ArgumentError.value(key, 'minimumTcb', 'no TCB component');
      }
      if (value < 0 || value > 255) {
        throw ArgumentError.value(value, 'minimumTcb.$key', 'not 0 to 255');
      }
    }
    for (final s in acceptedStatuses) {
      if (!tomSecretsTdxTcbStatuses.contains(s) || s == 'Revoked') {
        throw ArgumentError.value(s, 'acceptedTcbStatuses', 'no such status');
      }
    }
  }

  /// SEV-SNP: the least each named TCB component must report; empty: no
  /// minimum.
  final Map<String, int> minimumTcb;

  /// TDX: the statuses accepted; empty: every status but `Revoked`.
  final List<String> acceptedStatuses;

  /// Whether the release is refused when the collateral cannot be had or
  /// does not hold.
  final bool requireCollateral;

  /// Whether it asks for nothing beyond the default.
  bool get isDefault =>
      minimumTcb.isEmpty && acceptedStatuses.isEmpty && !requireCollateral;

  /// As the key file holds it.
  Map<String, Object?> toJson() => {
    if (minimumTcb.isNotEmpty) 'minimum': minimumTcb,
    if (acceptedStatuses.isNotEmpty) 'accepted': acceptedStatuses,
    if (requireCollateral) 'required': true,
  };

  /// From [toJson]; the default for anything that is none.
  static TomSecretsConfidentialTcbPolicy fromJson(Object? json) {
    if (json is! Map) return TomSecretsConfidentialTcbPolicy();
    try {
      return TomSecretsConfidentialTcbPolicy(
        minimumTcb: {
          for (final MapEntry(:key, :value)
              in ((json['minimum'] as Map?) ?? const {}).entries)
            '$key': value as int,
        },
        acceptedStatuses: [
          for (final s in (json['accepted'] as List?) ?? const []) '$s',
        ],
        requireCollateral: json['required'] == true,
      );
    } on Object {
      return TomSecretsConfidentialTcbPolicy();
    }
  }
}

/// Intel's PCS collateral of a TDX quote, each part null when it could not
/// be had: the bodies of the TCB info and the QE identity as PCS answered
/// them (`{"tcbInfo": {...}, "signature": "..."}`) with their issuer chains
/// (DER: the TCB signing certificate, the root), and the PCK and root CA
/// revocation lists (DER).
final class TomSecretsTdxCollateral {
  /// The collateral.
  TomSecretsTdxCollateral({
    this.tcbInfo,
    this.tcbInfoChain = const [],
    this.qeIdentity,
    this.qeIdentityChain = const [],
    this.pckCrl,
    this.rootCrl,
  });

  /// The TCB info's body.
  final String? tcbInfo;

  /// Its issuer chain.
  final List<Uint8List> tcbInfoChain;

  /// The QE identity's body.
  final String? qeIdentity;

  /// Its issuer chain.
  final List<Uint8List> qeIdentityChain;

  /// The PCK CA's revocation list.
  final Uint8List? pckCrl;

  /// The root CA's revocation list.
  final Uint8List? rootCrl;

  /// The certificates (DER) of a PCS issuer-chain header: URL-encoded PEM.
  static List<Uint8List> issuerChain(String header) => [
    for (final m in RegExp(
      r'-----BEGIN CERTIFICATE-----([^-]+)-----END CERTIFICATE-----',
    ).allMatches(Uri.decodeComponent(header)))
      base64.decode(m[1]!.replaceAll(RegExp(r'\s'), '')),
  ];
}

/// What the collateral says of a platform.
final class TomSecretsConfidentialTcb {
  /// A verdict.
  const TomSecretsConfidentialTcb({
    this.status,
    this.parts = const {},
    this.advisories = const [],
    this.unavailable = const [],
  });

  /// TDX: the status (the worst of [parts]); null where none was computed.
  final String? status;

  /// TDX: the status of each part: `platform`, `module`, `qe`.
  final Map<String, String> parts;

  /// The advisories Intel names for the levels found.
  final List<String> advisories;

  /// The collateral not checked, each with why.
  final List<String> unavailable;

  /// For an audit record: the status and what was not checked.
  List<String> get refs => [
    if (status case final s?) 'tcb: $s',
    for (final u in unavailable) 'unchecked: $u',
  ];
}

/// Checks [report] (as `tomSecretsVerifySevSnpReport` or
/// `tomSecretsVerifyTdxQuote` answered it) against the collateral at [now]
/// under [policy]: [amdCrl] (DER) for SEV-SNP, [tdx] for TDX; the TDX
/// collateral's signing chains end in one of [trustedTdxRoots]. Answers
/// the verdict. Throws [TomSecretsConfidentialRefused] (`revoked`, `tcb`,
/// `collateral`).
TomSecretsConfidentialTcb tomSecretsCheckConfidentialCollateral(
  TomSecretsConfidentialReport report, {
  required DateTime now,
  TomSecretsConfidentialTcbPolicy? policy,
  Uint8List? amdCrl,
  TomSecretsTdxCollateral? tdx,
  Set<String> trustedTdxRoots = const {tomSecretsIntelSgxRootFingerprint},
}) {
  final p = policy ?? TomSecretsConfidentialTcbPolicy();
  final verdict = switch (report.platform) {
    TomSecretsConfidentialPlatform.sevSnp => _sevSnp(report, now, p, amdCrl),
    TomSecretsConfidentialPlatform.tdx => _Tdx(
      report,
      now,
      tdx ?? TomSecretsTdxCollateral(),
      trustedTdxRoots,
    ).check(),
  };
  if (p.requireCollateral && verdict.unavailable.isNotEmpty) {
    throw TomSecretsConfidentialRefused(
      'collateral',
      'the platform\'s collateral is required and not checked: '
          '${verdict.unavailable.join('; ')}',
    );
  }
  final status = verdict.status;
  if (status != null &&
      p.acceptedStatuses.isNotEmpty &&
      !p.acceptedStatuses.contains(status)) {
    throw TomSecretsConfidentialRefused(
      'tcb',
      'the platform\'s TCB status $status is not one its approvers accept '
          '(${p.acceptedStatuses.join(', ')})',
    );
  }
  return verdict;
}

// ── SEV-SNP ─────────────────────────────────────────────────────────────

TomSecretsConfidentialTcb _sevSnp(
  TomSecretsConfidentialReport report,
  DateTime now,
  TomSecretsConfidentialTcbPolicy policy,
  Uint8List? crlDer,
) {
  final reported = report.reportedTcb ?? const {};
  for (final MapEntry(:key, :value) in policy.minimumTcb.entries) {
    final has = reported[key];
    if (has != null && has < value) {
      throw TomSecretsConfidentialRefused(
        'tcb',
        'the platform reports $key $has, below the minimum $value its '
            'approvers set',
      );
    }
  }
  final unavailable = <String>[];
  if (crlDer == null || report.chain.length < 3) {
    unavailable.add('AMD revocation list: not fetched');
  } else {
    final certs = [
      for (final c in report.chain) TomSecretsCertificate.parse(c),
    ];
    final (leaf, ask, ark) = (certs[0], certs[1], certs[2]);
    try {
      final crl = TomSecretsCrl.parse(crlDer);
      if (!crl.signedBy(ark)) {
        unavailable.add('AMD revocation list: not signed by the ARK');
      } else if (!crl.currentAt(now)) {
        unavailable.add('AMD revocation list: not current');
      } else if (crl.revokes(ask) || crl.revokes(leaf)) {
        throw TomSecretsConfidentialRefused(
          'revoked',
          'AMD revoked the ${crl.revokes(ask) ? 'ASK' : 'endorsement key'} '
              'that signed the report',
        );
      }
    } on FormatException catch (e) {
      unavailable.add('AMD revocation list: ${e.message}');
    }
  }
  return TomSecretsConfidentialTcb(unavailable: unavailable);
}

// ── TDX ─────────────────────────────────────────────────────────────────

/// The TDX check of one quote.
final class _Tdx {
  _Tdx(this.report, this.now, this.collateral, this.trustedRoots)
    : chain = [for (final c in report.chain) TomSecretsCertificate.parse(c)];

  final TomSecretsConfidentialReport report;
  final DateTime now;
  final TomSecretsTdxCollateral collateral;
  final Set<String> trustedRoots;
  final List<TomSecretsCertificate> chain;
  final List<String> unavailable = [];
  final List<String> advisories = [];
  final Map<String, String> parts = {};
  TomSecretsCrl? _rootCrl;

  TomSecretsCertificate get root => chain.last;

  TomSecretsConfidentialTcb check() {
    _revocations();
    final tcbInfo = _signed(
      collateral.tcbInfo,
      collateral.tcbInfoChain,
      'tcbInfo',
      'TCB info',
    );
    if (tcbInfo != null) _platform(tcbInfo);
    final qe = _signed(
      collateral.qeIdentity,
      collateral.qeIdentityChain,
      'enclaveIdentity',
      'QE identity',
    );
    if (qe != null) _qe(qe);
    final status = parts.isEmpty
        ? null
        : parts.values.reduce(
            (a, b) =>
                tomSecretsTdxTcbStatuses.indexOf(a) >=
                    tomSecretsTdxTcbStatuses.indexOf(b)
                ? a
                : b,
          );
    if (status == 'Revoked') {
      throw TomSecretsConfidentialRefused(
        'revoked',
        'Intel revoked the platform\'s TCB '
            '(${parts.entries.where((e) => e.value == 'Revoked').map((e) => e.key).join(', ')})',
      );
    }
    return TomSecretsConfidentialTcb(
      status: status,
      parts: parts,
      advisories: advisories,
      unavailable: unavailable,
    );
  }

  /// The PCK and root CA revocation lists.
  void _revocations() {
    final rootCrl = _crl(collateral.rootCrl, root, 'root CA revocation list');
    _rootCrl = rootCrl;
    if (rootCrl != null) {
      for (final ca in chain.sublist(1, chain.length - 1)) {
        if (rootCrl.revokes(ca)) {
          throw const TomSecretsConfidentialRefused(
            'revoked',
            'Intel revoked the CA that signed the PCK certificate',
          );
        }
      }
    }
    final pckCrl = _crl(collateral.pckCrl, chain[1], 'PCK revocation list');
    if (pckCrl != null && pckCrl.revokes(chain.first)) {
      throw const TomSecretsConfidentialRefused(
        'revoked',
        'Intel revoked the platform\'s PCK certificate',
      );
    }
  }

  TomSecretsCrl? _crl(
    Uint8List? der,
    TomSecretsCertificate issuer,
    String what,
  ) {
    if (der == null) {
      unavailable.add('$what: not fetched');
      return null;
    }
    try {
      final crl = TomSecretsCrl.parse(der);
      if (!crl.signedBy(issuer)) {
        unavailable.add('$what: not signed by its CA');
        return null;
      }
      if (!crl.currentAt(now)) {
        unavailable.add('$what: not current');
        return null;
      }
      return crl;
    } on FormatException catch (e) {
      unavailable.add('$what: ${e.message}');
      return null;
    }
  }

  /// The signed member [key] of [body], checked with [chainDer] up to a
  /// trusted root and current at [now]; null (named unavailable) when it
  /// does not hold.
  Map<String, Object?>? _signed(
    String? body,
    List<Uint8List> chainDer,
    String key,
    String what,
  ) {
    if (body == null) {
      unavailable.add('$what: not fetched');
      return null;
    }
    try {
      final raw = _member(body, key);
      final signature = (jsonDecode(body) as Map)['signature'] as String;
      final certs = [for (final c in chainDer) TomSecretsCertificate.parse(c)];
      if (certs.length < 2) {
        unavailable.add('$what: no issuer chain');
        return null;
      }
      final signer = certs.first;
      final chainRoot = certs.last;
      final fp = _hex(crypto.sha256.convert(chainRoot.der).bytes);
      if (!trustedRoots.contains(fp) ||
          !chainRoot.signedBy(chainRoot) ||
          !signer.signedBy(chainRoot) ||
          !signer.validAt(now)) {
        unavailable.add('$what: not signed under Intel\'s root');
        return null;
      }
      if (_rootCrl?.revokes(signer) ?? false) {
        throw TomSecretsConfidentialRefused(
          'revoked',
          'Intel revoked the key that signed the $what',
        );
      }
      if (!tomSecretsVerifyEcdsaRaw(
        signer.key,
        Uint8List.fromList(utf8.encode(raw)),
        _unhex(signature),
        sha: 256,
      )) {
        unavailable.add('$what: its signature does not hold');
        return null;
      }
      final value = jsonDecode(raw) as Map<String, Object?>;
      final issued = DateTime.parse(value['issueDate'] as String);
      final next = DateTime.parse(value['nextUpdate'] as String);
      if (now.isBefore(issued) || now.isAfter(next)) {
        unavailable.add('$what: not current');
        return null;
      }
      return value;
    } on TomSecretsConfidentialRefused {
      rethrow;
    } on Object catch (e) {
      unavailable.add('$what: malformed ($e)');
      return null;
    }
  }

  /// The platform's and the TDX module's levels.
  void _platform(Map<String, Object?> info) {
    final pck = _PckTcb.of(chain.first);
    if (pck == null) {
      unavailable.add('TCB info: the PCK certificate names no TCB');
      return;
    }
    if (info['id'] != 'TDX' ||
        '${info['fmspc']}'.toLowerCase() != pck.fmspc ||
        '${info['pceId']}'.toLowerCase() != pck.pceId) {
      unavailable.add('TCB info: another platform\'s');
      return;
    }
    final tee = report.teeTcbSvn!;
    final major = tee[1];
    final from = major > 0 ? 2 : 0;
    String? platform;
    for (final level in (info['tcbLevels'] as List).cast<Map>()) {
      final tcb = level['tcb'] as Map;
      final sgx = _svns(tcb['sgxtcbcomponents']);
      final tdxSvn = _svns(tcb['tdxtcbcomponents']);
      final reached =
          [
            for (var i = 0; i < 16; i++) pck.components[i] >= sgx[i],
          ].every((x) => x) &&
          pck.pceSvn >= (tcb['pcesvn'] as int) &&
          [for (var i = from; i < 16; i++) tee[i] >= tdxSvn[i]].every((x) => x);
      if (reached) {
        platform = level['tcbStatus'] as String;
        advisories.addAll(_advisories(level));
        break;
      }
    }
    if (platform == null) {
      throw const TomSecretsConfidentialRefused(
        'tcb',
        'no TCB level Intel publishes for this platform covers it',
      );
    }
    parts['platform'] = platform;
    _module(info, tee, major);
  }

  /// The TDX module: its signer and attributes, and (from major version 1)
  /// its own level.
  void _module(Map<String, Object?> info, Uint8List tee, int major) {
    final Map identity;
    if (major == 0) {
      identity = info['tdxModule'] as Map;
    } else {
      final id = 'TDX_${major.toString().padLeft(2, '0')}';
      final found = ((info['tdxModuleIdentities'] as List?) ?? const [])
          .cast<Map>()
          .where((m) => m['id'] == id)
          .firstOrNull;
      if (found == null) {
        throw TomSecretsConfidentialRefused(
          'tcb',
          'Intel publishes no identity of TDX module $id',
        );
      }
      identity = found;
    }
    final signer = _unhex(identity['mrsigner'] as String);
    final attributes = _unhex(identity['attributes'] as String);
    final mask = _unhex(identity['attributesMask'] as String);
    final seam = report.seamAttributes!;
    if (!_same(report.mrSignerSeam!, signer) ||
        !_maskedSame(seam, mask, attributes)) {
      throw const TomSecretsConfidentialRefused(
        'tcb',
        'the TDX module is not one Intel signed',
      );
    }
    if (major == 0) return;
    for (final level in (identity['tcbLevels'] as List).cast<Map>()) {
      if (tee[0] >= ((level['tcb'] as Map)['isvsvn'] as int)) {
        parts['module'] = level['tcbStatus'] as String;
        advisories.addAll(_advisories(level));
        return;
      }
    }
    throw const TomSecretsConfidentialRefused(
      'tcb',
      'no level Intel publishes for this TDX module covers it',
    );
  }

  /// The Quoting Enclave against its identity.
  void _qe(Map<String, Object?> identity) {
    if (identity['id'] != 'TD_QE') {
      unavailable.add('QE identity: not the TD quoting enclave\'s');
      return;
    }
    final r = report.qeReport!;
    final b = ByteData.sublistView(r);
    final misc = b.getUint32(16, Endian.little);
    final miscId = int.parse(identity['miscselect'] as String, radix: 16);
    final miscMask = int.parse(identity['miscselectMask'] as String, radix: 16);
    final holds =
        misc & miscMask == miscId &&
        _maskedSame(
          Uint8List.sublistView(r, 48, 64),
          _unhex(identity['attributesMask'] as String),
          _unhex(identity['attributes'] as String),
        ) &&
        _same(
          Uint8List.sublistView(r, 128, 160),
          _unhex(identity['mrsigner'] as String),
        ) &&
        b.getUint16(256, Endian.little) == identity['isvprodid'];
    if (!holds) {
      throw const TomSecretsConfidentialRefused(
        'tcb',
        'the quote was not made by Intel\'s TD quoting enclave',
      );
    }
    final isvsvn = b.getUint16(258, Endian.little);
    for (final level in (identity['tcbLevels'] as List).cast<Map>()) {
      if (isvsvn >= ((level['tcb'] as Map)['isvsvn'] as int)) {
        parts['qe'] = level['tcbStatus'] as String;
        advisories.addAll(_advisories(level));
        return;
      }
    }
    parts['qe'] = 'OutOfDate';
  }
}

/// The TCB a PCK certificate names (its SGX extension).
final class _PckTcb {
  _PckTcb(this.components, this.pceSvn, this.fmspc, this.pceId);

  final List<int> components;
  final int pceSvn;
  final String fmspc;
  final String pceId;

  static const String _sgx = '1.2.840.113741.1.13.1';

  static _PckTcb? of(TomSecretsCertificate pck) {
    final ext = pck.extensions[_sgx];
    if (ext == null) return null;
    try {
      final components = List.filled(16, 0);
      int? pceSvn;
      String? fmspc;
      String? pceId;
      for (final entry in TomSecretsDer.at(ext, 0).children) {
        final parts = entry.children;
        switch (parts.first.oid) {
          case '$_sgx.2':
            for (final c in parts[1].children) {
              final cp = c.children;
              final n = int.parse(cp.first.oid.split('.').last);
              if (n <= 16) components[n - 1] = _int(cp[1].value);
              if (n == 17) pceSvn = _int(cp[1].value);
            }
          case '$_sgx.3':
            pceId = _hex(parts[1].value);
          case '$_sgx.4':
            fmspc = _hex(parts[1].value);
        }
      }
      if (pceSvn == null || fmspc == null || pceId == null) return null;
      return _PckTcb(components, pceSvn, fmspc, pceId);
    } on Object {
      return null;
    }
  }
}

/// The raw JSON text of the top-level member [key] of [body], exactly as
/// signed.
String _member(String body, String key) {
  final at = body.indexOf('"$key"');
  if (at < 0) throw FormatException('no $key');
  final start = body.indexOf('{', at);
  var depth = 0;
  var inString = false;
  for (var i = start; i < body.length; i++) {
    final c = body[i];
    if (inString) {
      if (c == '\\') {
        i++;
      } else if (c == '"') {
        inString = false;
      }
    } else if (c == '"') {
      inString = true;
    } else if (c == '{') {
      depth++;
    } else if (c == '}' && --depth == 0) {
      return body.substring(start, i + 1);
    }
  }
  throw FormatException('$key is not closed');
}

List<int> _svns(Object? components) => [
  for (final c in (components as List).cast<Map>()) c['svn'] as int,
  ...List.filled(16, 0),
].sublist(0, 16);

List<String> _advisories(Map level) => [
  for (final a in (level['advisoryIDs'] as List?) ?? const []) '$a',
];

bool _maskedSame(List<int> value, List<int> mask, List<int> expected) {
  if (value.length < mask.length || expected.length < mask.length) {
    return false;
  }
  for (var i = 0; i < mask.length; i++) {
    if (value[i] & mask[i] != expected[i] & mask[i]) return false;
  }
  return true;
}

bool _same(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var d = 0;
  for (var i = 0; i < a.length; i++) {
    d |= a[i] ^ b[i];
  }
  return d == 0;
}

int _int(List<int> v) => v.fold(0, (a, b) => (a << 8) | b);

String _hex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

Uint8List _unhex(String hex) => Uint8List.fromList([
  for (var i = 0; i + 1 < hex.length; i += 2)
    int.parse(hex.substring(i, i + 2), radix: 16),
]);
