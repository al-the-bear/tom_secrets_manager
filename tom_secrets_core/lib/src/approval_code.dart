// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The approval code and its token (protocol.md 9.5, 9.6; TD-3): a waiting
/// request on a host without a connected approver shows a ten-character
/// code; a trusted device answers it with a 26-character single-use token,
/// an HMAC-SHA256 tag under the approval-token key the two share.
library;

import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:tom_secrets_client/tom_secrets_client.dart'
    show TomSecretReference;

import 'package:tom_secure_link/tom_secure_link.dart'
    show TomApprovalCodes, TomApprovalMatch, tomLpList, tomLps;

/// The decisions a prompt or a token carries.
const List<String> tomSecretsDecisions = ['once', 'always', 'folder', 'never'];

/// The decisions a prompt is answered with: [tomSecretsDecisions] and
/// `confirm` ("Always, but confirm each use"): a grant that decides which
/// login a client gets and asks for a one-click confirmation at each use
/// (protocol.md 7.3). An approval code carries no `confirm`.
const List<String> tomSecretsPromptDecisions = [
  'once',
  'always',
  'confirm',
  'folder',
  'never',
];

/// The request digest (9.5): what the waiting request is, from the
/// identity's `kind`, `exe`, `interpreter`, `script`, `cwd`, `uid` and
/// `args` (protocol.md 7.1) and the references in canonical form.
Uint8List tomSecretsRequestDigest(
  Map<String, Object?> identity,
  List<String> refs,
) {
  final data = BytesBuilder()..add(tomLps('tsm-approval-request-v1'));
  for (final name in ['kind', 'exe', 'interpreter', 'script', 'cwd']) {
    data.add(tomLps((identity[name] as String?) ?? ''));
  }
  data
    ..add(tomLps('${identity['uid']}'))
    ..add(
      tomLpList([
        for (final a in (identity['args'] as List?) ?? const []) '$a',
      ]),
    )
    ..add(
      tomLpList([
        for (final ref in refs)
          TomSecretReference.parse(ref, realms: false).canonical,
      ]),
    );
  return Uint8List.fromList(crypto.sha256.convert(data.toBytes()).bytes);
}

/// tsm's approval codes in `tom_secure_link` (protocol.md 9.5, 9.6): codes
/// under `tsm-approval-code-v1`, tokens under `tsm-code-token-v1` carrying
/// one of [tomSecretsDecisions].
const TomApprovalCodes tomSecretsApprovalCodes = TomApprovalCodes(
  codeLabel: 'tsm-approval-code-v1',
  tokenLabel: 'tsm-code-token-v1',
  decisions: tomSecretsDecisions,
);

/// The approval code (9.5) of the request [approvalId] waiting on [host]:
/// the first 10 base32 characters of SHA-256(lps("tsm-approval-code-v1")
/// || lps(host) || lps(approvalId) || the request digest).
String tomSecretsApprovalCode(
  String host,
  String approvalId,
  Map<String, Object?> identity,
  List<String> refs,
) => tomSecretsApprovalCodes.code(
  host,
  approvalId,
  tomSecretsRequestDigest(identity, refs),
);

/// The token (9.6) a trusted device computes under the 32-byte [tokenKey]
/// for [code] shown on [host]: base32 of the first 16 bytes of
/// HMAC-SHA256(key, lps("tsm-code-token-v1") || lps(host) || lps(code in
/// upper case) || lps(decision)), 26 characters.
String tomSecretsCodeToken(
  List<int> tokenKey,
  String host,
  String code,
  String decision,
) => tomSecretsApprovalCodes.token(tokenKey, host, code, decision);

/// A token or code as typed: upper case, without spaces.
String tomSecretsNormalizeCode(String text) => TomApprovalCodes.normalize(text);

/// The request a token [token] typed on [host] answers among the [codes]
/// waiting there, under one of [tokenKeys]; null when it matches nothing or
/// is malformed. Every candidate is compared in constant time.
TomApprovalMatch? tomSecretsRedeemToken(
  String token,
  Iterable<String> codes,
  Iterable<List<int>> tokenKeys,
  String host,
) => tomSecretsApprovalCodes.redeem(token, codes, tokenKeys, host);
