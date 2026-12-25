// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Sigstore image signatures verified offline (protocol.md 6.31):
/// a test Fulcio root and Rekor key (`sigstore_testing.dart`); a signature
/// by an identity holds for its digest and names the identity and issuer;
/// another digest, a changed signature, an entry outside the certificate's
/// validity, an entry of another payload, another trust root and another
/// Rekor key are refused. Demo keys only.
library;

import 'package:test/test.dart';
import 'package:tom_secrets_core/sigstore_testing.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

void main() {
  final fixture = TomSecretsSigstoreFixture.create();
  final digest = 'sha256:${'a1' * 32}';
  const identity =
      'https://github.com/acme/web-api/.github/workflows/release.yml'
      '@refs/heads/main';
  const issuer = 'https://token.actions.githubusercontent.com';

  Matcher refused(String reason) => throwsA(
    isA<TomSecretsSigstoreException>().having(
      (e) => e.reason,
      'reason',
      reason,
    ),
  );

  test('a signature holds for its digest and names identity and issuer', () {
    final s = fixture.sign(digest: digest, identity: identity, issuer: issuer);
    final signer = tomSecretsVerifyCosign(
      s,
      digest: digest,
      root: fixture.trustRoot,
    );
    expect(signer.identity, identity);
    expect(signer.issuer, issuer);
    expect(signer.digest, digest);
  });

  test('refused: another digest, a changed signature, outside the '
      'certificate\'s validity, another trust root or Rekor key', () {
    final s = fixture.sign(digest: digest, identity: identity, issuer: issuer);
    expect(
      () => tomSecretsVerifyCosign(
        s,
        digest: 'sha256:${'b2' * 32}',
        root: fixture.trustRoot,
      ),
      refused('digest'),
    );
    expect(
      () => tomSecretsVerifyCosign(
        fixture.sign(
          digest: digest,
          identity: identity,
          issuer: issuer,
          tamper: true,
        ),
        digest: digest,
        root: fixture.trustRoot,
      ),
      refused('entry'),
      reason: 'the entry names the signature as made',
    );
    final now = DateTime.now().toUtc();
    expect(
      () => tomSecretsVerifyCosign(
        fixture.sign(
          digest: digest,
          identity: identity,
          issuer: issuer,
          notBefore: now.subtract(const Duration(hours: 1)),
          integrated: now,
        ),
        digest: digest,
        root: fixture.trustRoot,
      ),
      refused('validity'),
    );
    final other = TomSecretsSigstoreFixture.create('another-sigstore');
    expect(
      () => tomSecretsVerifyCosign(s, digest: digest, root: other.trustRoot),
      refused('rekor'),
    );
    // Rekor as ours, Fulcio another's: the chain does not reach it.
    final mixed = TomSecretsSigstoreTrustRoot(
      fulcio: [other.fulcioPem],
      rekor: [fixture.rekorPem],
    );
    expect(
      () => tomSecretsVerifyCosign(
        TomSecretsCosignSignature(
          payload: s.payload,
          signature: s.signature,
          certificate: s.certificate,
          bundle: s.bundle,
        ),
        digest: digest,
        root: mixed,
      ),
      refused('chain'),
    );
    // The entry of another signature.
    final second = fixture.sign(
      digest: digest,
      identity: 'mailto:mallory@example.com',
      issuer: issuer,
    );
    expect(
      () => tomSecretsVerifyCosign(
        TomSecretsCosignSignature(
          payload: s.payload,
          signature: s.signature,
          certificate: s.certificate,
          chain: s.chain,
          bundle: second.bundle,
        ),
        digest: digest,
        root: fixture.trustRoot,
      ),
      refused('entry'),
    );
  });

  test('Sigstore\'s trusted_root.json is read with its windows', () {
    final now = DateTime.now().toUtc();
    final s = fixture.sign(digest: digest, identity: identity, issuer: issuer);
    TomSecretsSigstoreTrustRoot root(Map<String, Object?> json) =>
        TomSecretsSigstoreTrustRoot.fromJson(json);
    expect(
      tomSecretsVerifyCosign(
        s,
        digest: digest,
        root: root(fixture.trustedRootJson()),
      ).identity,
      identity,
    );
    // A log key whose window ended before the entry signs nothing.
    expect(
      () => tomSecretsVerifyCosign(
        s,
        digest: digest,
        root: root(
          fixture.trustedRootJson(
            rekorUntil: now.subtract(const Duration(days: 1)),
          ),
        ),
      ),
      refused('rekor'),
    );
    // A certificate authority not yet valid at the entry's time.
    expect(
      () => tomSecretsVerifyCosign(
        s,
        digest: digest,
        root: root(
          fixture.trustedRootJson(fulcioFrom: now.add(const Duration(days: 1))),
        ),
      ),
      refused('chain'),
    );
  });

  test('a trust root without Rekor keys is refused', () {
    expect(
      () => TomSecretsSigstoreTrustRoot(fulcio: [fixture.fulcioPem], rekor: []),
      refused('trust_root'),
    );
  });
}
