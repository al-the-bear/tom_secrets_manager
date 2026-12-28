// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A server on a confidential VM (security.md, Measured key
/// release, M2; protocol.md 6.11): `mbp` (a desktop approver) and `srv` (a
/// service in server mode on a fake SEV-SNP or TDX guest, signed by demo
/// chains) linked over the approval link. The expectation is written from a
/// confidential release statement, the slot secret escrowed into the key
/// file, kept by `srv` in memory only from then on, and released by `mbp`
/// at `srv`'s next start once its evidence holds; another launch
/// measurement, another service version or no escrow get nothing and say
/// why; removed, the secret comes back. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 4))
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_core/confidential_testing.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

/// A fake guest of [platform], measuring [measurement] (48 bytes; TDX its
/// MRTD).
final class _FakeGuest implements TomSecretsConfidentialGuest {
  _FakeGuest(this.platform, this.measurement);

  @override
  final TomSecretsConfidentialPlatform platform;

  List<int> measurement;
  int reports = 0;

  String get state => platform == TomSecretsConfidentialPlatform.sevSnp
      ? tomSecretsConfidentialState({'measurement': measurement})
      : tomSecretsConfidentialState({
          'mrtd': measurement,
          'rtmr0': List.filled(48, 0),
          'rtmr1': List.filled(48, 0),
          'rtmr2': List.filled(48, 0),
        });

  @override
  Future<TomSecretsConfidentialEvidence> report(Uint8List reportData) async {
    reports++;
    if (platform == TomSecretsConfidentialPlatform.sevSnp) {
      final certs = TomSecretsFakeConfidential.snpCertificates;
      return TomSecretsConfidentialEvidence(
        platform,
        TomSecretsFakeConfidential.snpReport(
          measurement: measurement,
          reportData: reportData,
        ),
        certificates: {'vcek': certs[0], 'ask': certs[1], 'ark': certs[2]},
      );
    }
    return TomSecretsConfidentialEvidence(
      platform,
      TomSecretsFakeConfidential.tdxQuote(
        mrtd: measurement,
        reportData: reportData,
      ),
    );
  }
}

/// An identity store kept in memory, named as the system install's.
final class _SystemIdentityStore implements TomSecretsIdentitySecretStore {
  static final Map<String, Uint8List> _secrets = {};

  @override
  String get name => 'system';

  @override
  Future<Map<String, Object?>> seal(Uint8List secret, File file) async {
    _secrets[file.path] = Uint8List.fromList(secret);
    return {'store': name};
  }

  @override
  Future<Uint8List> open(Map<String, Object?> sealed, File file) async =>
      Uint8List.fromList(
        _secrets[file.path] ??
            (throw const TomSecretsIdentityKeyUnavailable('not in memory')),
      );

  @override
  Future<void> forget(Map<String, Object?> sealed, File file) async =>
      _secrets.remove(file.path);
}

void main() {
  late Demo demoA;
  late Demo demoB;
  late TomSecretsService mbp;
  late TomSecretsService srv;
  late TomSecretsAdminClient adminA;
  late TomSecretsAdminClient adminB;
  late _FakeGuest guest;
  late TomSecretsApproverKey pipeline;
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  Future<void> until(FutureOr<bool> Function() done, String what) async {
    final end = DateTime.now().add(const Duration(seconds: 60));
    while (DateTime.now().isBefore(end)) {
      if (await done()) return;
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    fail('not within 60 s: $what');
  }

  String keyFilePath() => '${demoA.dir}/${tomSecretsHostKeysPath('srv')}';

  /// mbp and srv paired over an approval link, srv in server mode on a
  /// fake guest of [platform] serving the vault `team`.
  Future<void> pair(TomSecretsConfidentialPlatform platform) async {
    demoA = await Demo.create();
    demoB = await Demo.create();
    demoB.bootstrap = TomSecretsBootstrap(
      hostKeys: 'file:${keyFilePath()}',
      dataDirectory: '${demoB.dir}/data',
    );
    guest = _FakeGuest(platform, List.filled(48, 0x11));
    mbp = await demoA.start(
      transport: transport,
      host: 'mbp',
      fakeConfidentialRoots: true,
    );
    srv = await demoB.start(
      transport: transport,
      host: 'srv',
      policy: null,
      identityStore: _SystemIdentityStore(),
      confidentialGuest: guest,
      confidentialReleaseTimeout: const Duration(seconds: 20),
    );
    adminA = await TomSecretsAdminClient.connect(
      demoA.runtime(transport),
      demoA.adminKey,
    );
    addTearDown(adminA.close);
    adminB = await TomSecretsAdminClient.connect(
      demoB.runtime(transport),
      demoB.adminKey,
    );
    addTearDown(adminB.close);
    await adminA.unlock(primaryPassword);
    await adminB.request('unlock');
    final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final linkPort = probe.port;
    await probe.close();
    await srv.deviceContainer!.write(
      TomSecretsDeviceSettings(approvalLink: '127.0.0.1:$linkPort'),
    );
    await adminB.request('lock');
    await adminB.request('unlock');
    final tokenKey = Uint8List(32)..[0] = 5;
    srv.trust.approvers.add(
      TomSecretsRecordedApprover(
        device: 'mbp',
        approverKey: (await mbp.trust.approverKey()).publicKey,
        linkKey: (await mbp.trust.linkKey()).publicKey,
        tokenKey: tokenKey,
      ),
    );
    await srv.writeTrust();
    mbp.trust.hosts.add(
      TomSecretsRecordedHost(
        host: 'srv',
        linkKey: (await srv.trust.linkKey()).publicKey,
        tokenKey: tokenKey,
        address: '127.0.0.1:$linkPort',
      ),
    );
    await mbp.writeTrust();
    final mbpApprover = (await mbp.trust.approverKey()).publicKey.toJson();
    final mbpSlot = (await mbp.trust.slotKey()).publicKey.toBase64();
    await adminA.request('lock');
    final primary = await KdbxFormat().read(
      File(demoA.primaryPath).readAsBytesSync(),
      Credentials(ProtectedValue.fromString(primaryPassword)),
    );
    final records = TomSecretsDeviceRecords(primary)
      ..put(
        TomSecretsDeviceRecord(
          device: 'mbp',
          paired: DateTime.utc(2026, 12),
          approverKey: mbpApprover,
          outerKey: mbpSlot,
        ),
      )
      ..put(
        TomSecretsDeviceRecord(
          device: 'srv',
          paired: DateTime.utc(2026, 12),
          approverKey: (await srv.trust.approverKey()).publicKey.toJson(),
          outerKey: (await srv.trust.slotKey()).publicKey.toBase64(),
          serverMode: true,
        ),
      );
    expect(records.list(), hasLength(2));
    File(demoA.primaryPath).writeAsBytesSync(await primary.save());
    await adminA.unlock(primaryPassword);
    mbp.approverLinks!.refresh();
    await until(
      () => mbp.approverLinks!.connected.contains('srv'),
      'mbp opened the link to srv',
    );
    await adminA.request('host.keys.set', {
      'host': 'srv',
      'vaults': ['team'],
    });
    await adminB.request('reload');
    // The pipeline's release key for srv's VM image.
    pipeline = await TomSecretsApproverKey.fromSeeds(
      List.filled(32, 41),
      List.filled(32, 42),
    );
    final set = await adminA.request('host.releaseKey.set', {
      'host': 'srv',
      'keyId': pipeline.keyId,
      'key': pipeline.publicKey.toJson(),
      'scope': {
        'programs': ['tom-secrets-cvm'],
      },
    });
    expect(set['where'], 'key file');
  }

  Future<Map<String, Object?>> statement(String state, String version) =>
      TomSecretsRelease.sign(
        pipeline,
        id: 'cvm-$version',
        program: 'tom-secrets-cvm',
        platform: guest.platform.id,
        version: version,
        hash: state,
        released: DateTime.now().toUtc(),
      );

  /// mbp's audit records of [outcome].
  Future<List<TomSecretsAuditRecord>> audited(String outcome) async => [
    for (final r in await mbp.audit!.query(
      from: DateTime.now().toUtc().subtract(const Duration(hours: 1)),
      to: DateTime.now().toUtc().add(const Duration(hours: 1)),
    ))
      if (r.outcome == outcome) r,
  ];

  /// srv locked and unlocked again: its next start.
  Future<void> restart() async {
    await adminB.request('lock');
    await adminB.request('unlock');
  }

  for (final platform in TomSecretsConfidentialPlatform.values) {
    test('${platform.id}: the expectation from a release statement, the slot '
        'secret escrowed and kept in memory only, released at the next '
        'start to the expected evidence; level confidential', () async {
      await pair(platform);
      final slot = srv.trust.slotSecretBase64;
      // Expected before escrowed: srv still keeps its slot key at rest.
      var answer = await adminA.request('host.confidential.set', {
        'host': 'srv',
        'platform': platform.id,
        'release': await statement(guest.state, tomSecretsServiceVersion),
      });
      var e = answer['confidential']! as Map;
      expect(e['current'], guest.state);
      expect(e['currentVersion'], tomSecretsServiceVersion);
      expect(e['escrowed'], isFalse);
      expect(srv.trust.confidential, isNull);
      // Escrowed over the link: srv hands it over (once its evidence
      // works) and drops it from what it writes once its key file says so.
      answer = await adminA.request('host.confidential.set', {
        'host': 'srv',
        'escrow': true,
      });
      e = answer['confidential']! as Map;
      expect(e['escrowed'], isTrue);
      expect(e.containsKey('slotSecret'), isFalse, reason: 'never answered');
      expect(guest.reports, 1, reason: 'the escrow checked its evidence');
      await adminB.request('reload');
      expect(srv.trust.confidential, platform.id);
      expect(srv.trust.toJson().containsKey('slotSecret'), isFalse);
      expect(srv.trust.slotSecretBase64, slot, reason: 'still in memory');

      // The next start: released by mbp to this evidence.
      await restart();
      expect(srv.isLocked, isFalse);
      expect(srv.trust.slotSecretBase64, slot);
      expect(guest.reports, greaterThanOrEqualTo(2));
      final status = await adminB.request('status');
      final identity = status['identity']! as Map;
      expect(identity['protection'], 'confidential');
      expect((identity['confidential']! as Map)['platform'], platform.id);
      expect((identity['confidential']! as Map)['releasedBy'], 'mbp');
      final released = await audited('confidential_release');
      expect(released, isNotEmpty);
      expect(released.last.refs, contains('state: ${guest.state}'));
      // It serves its vault with the released key.
      expect((status['stores']! as List).cast<Map>().map((s) => s['name']), [
        'team',
      ]);
    });
  }

  test('another launch measurement, another service version, no '
      'expectation: nothing released, srv says why; an update releases both '
      'images; removed, srv keeps its slot key at rest again', () async {
    await pair(TomSecretsConfidentialPlatform.sevSnp);
    final slot = srv.trust.slotSecretBase64;
    final expected = guest.state;
    await adminA.request('host.confidential.set', {
      'host': 'srv',
      'platform': 'sev-snp',
      'release': await statement(expected, tomSecretsServiceVersion),
      'escrow': true,
    });
    await adminB.request('reload');
    expect(srv.trust.confidential, 'sev-snp');

    // Another image: refused.
    guest.measurement = List.filled(48, 0x22);
    await expectLater(
      restart(),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.message,
          'message',
          contains('measurement'),
        ),
      ),
    );
    expect(srv.isLocked, isTrue);
    expect(await audited('confidential_refused:measurement'), isNotEmpty);

    // The next image during an update, of another version: refused for its
    // version, released once the statement names this one.
    final next = guest.state;
    await adminA.request('host.confidential.set', {
      'host': 'srv',
      'release': await statement(next, '0.0.1'),
    });
    await expectLater(restart(), throwsA(isA<TomSecretsAdminException>()));
    expect(await audited('confidential_refused:version'), isNotEmpty);
    await adminA.request('host.confidential.set', {
      'host': 'srv',
      'cancelNext': true,
    });
    final answer = await adminA.request('host.confidential.set', {
      'host': 'srv',
      'release': await statement(next, tomSecretsServiceVersion),
    });
    expect((answer['confidential']! as Map)['next'], next);
    await adminB.request('unlock');
    expect(srv.isLocked, isFalse);
    // Finished: the new image is the only one released.
    final finished = await adminA.request('host.confidential.set', {
      'host': 'srv',
      'finish': true,
    });
    expect((finished['confidential']! as Map)['current'], next);
    expect((finished['confidential']! as Map).containsKey('next'), isFalse);

    // Removed: the secret comes back over the link, srv keeps it at rest.
    // srv's start closed the link; mbp opens it again on its own.
    mbp.approverLinks!.refresh();
    await until(
      () => mbp.approverLinks!.connected.contains('srv'),
      'mbp opened the link to srv again',
    );
    final removed = await adminA.request('host.confidential.set', {
      'host': 'srv',
      'remove': true,
    });
    expect(removed.containsKey('confidential'), isFalse);
    expect(srv.trust.confidential, isNull);
    expect(srv.trust.toJson()['slotSecret'], slot);
    await adminB.request('reload');
    expect(srv.trust.confidential, isNull);
    await restart();
    expect(srv.isLocked, isFalse);
    expect(
      ((await adminB.request('status'))['identity']! as Map)['protection'],
      'system',
    );
    expect(
      (await adminA.request('host.confidential.get', {
        'host': 'srv',
      })).containsKey('confidential'),
      isFalse,
    );
  });

  test('refusals of the request itself: another platform, no group or '
      'unknown host, a release of another platform', () async {
    await pair(TomSecretsConfidentialPlatform.tdx);
    await expectLater(
      adminA.request('host.confidential.set', {
        'host': 'nobody',
        'platform': 'tdx',
      }),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.details['reason'],
          'reason',
          'confidential',
        ),
      ),
    );
    await expectLater(
      adminA.request('host.confidential.set', {'host': 'srv'}),
      throwsA(isA<TomSecretsAdminException>()),
    );
    await adminA.request('host.confidential.set', {
      'host': 'srv',
      'platform': 'tdx',
    });
    final snpState = tomSecretsConfidentialState({
      'measurement': List.filled(48, 1),
    });
    await expectLater(
      adminA.request('host.confidential.set', {
        'host': 'srv',
        'release': await TomSecretsRelease.sign(
          pipeline,
          id: 'snp',
          program: 'tom-secrets-cvm',
          platform: 'sev-snp',
          version: '1',
          hash: snpState,
          released: DateTime.now().toUtc(),
        ),
      }),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.details['reason'],
          'reason',
          'release_platform',
        ),
      ),
    );
  });
}
