// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A server split into a Nitro enclave and its parent instance
/// (security.md, Measured key release; protocol.md 6.11):
///
/// - the channel's streams over the loopback stand-in for vsock (a Unix
///   socket), and over real vsock where Linux has it (CID 1, loopback);
/// - the Nitro Secure Module's request and answer;
/// - KMS's attested release against a fake NSM (a test CA in place of the
///   AWS Nitro root) and a fake KMS whose key policy names the image's
///   PCRs: the expected image gets the key wrapped to its own key pair,
///   another image nothing, a key answered in the clear is refused;
/// - a server group member's sealed state taken into an enclave through
///   that release, the enclave serving the clients its parent measures and
///   forwards, deciding and auditing them, refusing what it refuses
///   (another image gets no state at all; a connection the parent no longer
///   binds to its program is refused), and sealing its state again through
///   the parent.
///
/// Demo keys and values only.
@TestOn('vm')
@Timeout(Duration(minutes: 4))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_core_cloud_credentials/tom_core_cloud_credentials.dart'
    show TomAwsCredentials;
import 'package:tom_core_secrets_providers/aws.dart'
    show TomAwsKmsKeyEncryptionKey;
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'server_read_only_test.dart' show MemoryMailbox;
import 'support/nitro_fakes.dart';
import 'support/setup.dart';
import 'support/workload_fakes.dart';

const _region = 'eu-central-1';

Future<TomAwsCredentials> _credentials() async => const TomAwsCredentials(
  accessKeyId: 'instance-role',
  secretAccessKey: 'demo-secret-of-instance-role',
  sessionToken: 'demo-session',
);

/// A channel pair through [transport]: the parent's and the enclave's.
Future<(TomSecretsEnclaveMux, TomSecretsEnclaveMux, TomSecretsEnclaveListener)>
_pair(TomSecretsEnclaveTransport transport) async {
  final listener = await transport.listen();
  final accepted = listener.connections.first;
  final enclave = TomSecretsEnclaveMux(
    await transport.connect(),
    parent: false,
  );
  final parent = TomSecretsEnclaveMux(await accepted, parent: true);
  return (parent, enclave, listener);
}

Future<void> _streams(TomSecretsEnclaveTransport transport) async {
  final (parent, enclave, listener) = await _pair(transport);
  addTearDown(listener.close);
  addTearDown(parent.close);
  addTearDown(enclave.close);
  // The parent echoes `echo` streams and refuses everything else.
  parent.incoming.listen((s) {
    if (s.kind != 'echo') {
      s.refuse('no ${s.kind} here');
      return;
    }
    s.control({'header': s.header});
    s.input.listen(s.add, onDone: s.close);
  });
  final random = Random(7);
  final big = Uint8List.fromList(
    List.generate(
      3 * tomSecretsEnclaveMaxFrame + 17,
      (_) => random.nextInt(256),
    ),
  );
  Future<Uint8List> echo(List<int> data) async {
    final s = enclave.open('echo', {'n': data.length});
    expect(await s.nextControl(), {
      'header': {'n': data.length},
    });
    final got = BytesBuilder();
    final done = s.input.forEach(got.add);
    s.add(data);
    while (got.length < data.length) {
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
    s.close();
    await done;
    return got.takeBytes();
  }

  // Several streams at once, one longer than a frame.
  final results = await Future.wait([
    echo(big),
    echo(utf8.encode('first')),
    echo(utf8.encode('second')),
  ]);
  expect(results[0], big);
  expect(utf8.decode(results[1]), 'first');
  expect(utf8.decode(results[2]), 'second');
  // The other way: the parent opens, the enclave answers.
  enclave.incoming.listen((s) => s.control({'pong': s.header['ping']}));
  expect(await parent.request('ping', {'ping': 3}), {'pong': 3});
  // A refused stream says why.
  await expectLater(
    enclave.request('nope'),
    throwsA(
      isA<StateError>().having((e) => e.message, 'message', 'no nope here'),
    ),
  );
  // The channel's end ends every stream.
  final open = enclave.open('echo');
  await open.nextControl();
  parent.close();
  await open.done.timeout(const Duration(seconds: 5));
  await enclave.done.timeout(const Duration(seconds: 5));
}

/// A byte channel in memory, written to by hand.
final class _RawChannel implements TomSecretsByteChannel {
  final StreamController<List<int>> _in = StreamController();
  bool destroyed = false;

  @override
  Stream<List<int>> get input => _in.stream;

  @override
  void add(List<int> bytes) {}

  @override
  Future<void> flush() async {}

  @override
  void destroy() => destroyed = true;
}

Uint8List _frame(int id, int type, List<int> payload) {
  final h = ByteData(9)
    ..setUint32(0, id)
    ..setUint8(4, type)
    ..setUint32(5, payload.length);
  return Uint8List.fromList([...h.buffer.asUint8List(), ...payload]);
}

/// The measurer of this process, whose binding reports [problem] once set.
final class _SwitchBinding implements TomSecretsPeerMeasurer {
  String? problem;
  int checks = 0;

  @override
  Future<TomSecretsPeerMeasurement> measure(Socket socket) async =>
      TomSecretsPeerMeasured(
        tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!),
        binding: _Check(this),
      );
}

final class _Check implements TomSecretsPeerBinding {
  _Check(this.owner);
  final _SwitchBinding owner;

  @override
  Future<String?> check() async {
    owner.checks++;
    return owner.problem;
  }
}

void main() {
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  group('the channel', () {
    test('streams both ways over the loopback stand-in: several at once, '
        'longer than a frame, JSON beside the bytes, refused, ended with '
        'the channel', () async {
      final dir = Directory.systemTemp.createTempSync('tsme');
      addTearDown(() => dir.deleteSync(recursive: true));
      await _streams(TomSecretsUnixEnclaveTransport('${dir.path}/c.sock'));
    });

    test('a frame that breaks the rules ends the channel', () async {
      for (final bad in [
        // The enclave opens even ids; the parent's side refuses one.
        _frame(2, 1, utf8.encode('{"kind":"x","header":{}}')),
        // An unknown type.
        _frame(1, 9, const []),
        // An open that is no JSON.
        _frame(1, 1, utf8.encode('nope')),
        // A frame longer than allowed.
        ByteData(9)
          ..setUint32(0, 1)
          ..setUint8(4, 2)
          ..setUint32(5, tomSecretsEnclaveMaxFrame + 1),
      ]) {
        final raw = _RawChannel();
        final mux = TomSecretsEnclaveMux(raw, parent: false);
        raw._in.add(
          bad is ByteData ? bad.buffer.asUint8List() : bad as List<int>,
        );
        await mux.done.timeout(const Duration(seconds: 2));
        expect(raw.destroyed, isTrue);
      }
    });

    test(
      'over vsock (Linux, the loopback CID)',
      () async {
        final port = 20000 + Random().nextInt(20000);
        await _streams(TomSecretsVsockEnclaveTransport(cid: 1, port: port));
      },
      skip: Platform.isLinux && Platform.environment['TSM_VSOCK'] == '1'
          ? false
          : 'vsock needs Linux with vsock_loopback (TSM_VSOCK=1)',
    );

    test('the enclave waits for a parent that starts after it, for a '
        'while', () async {
      final dir = Directory.systemTemp.createTempSync('tsme');
      addTearDown(() => dir.deleteSync(recursive: true));
      final transport = TomSecretsUnixEnclaveTransport('${dir.path}/c.sock');
      final connecting = tomSecretsConnectToParent(
        transport,
        every: const Duration(milliseconds: 50),
      );
      await Future<void>.delayed(const Duration(milliseconds: 300));
      final listener = await transport.listen();
      addTearDown(listener.close);
      final channel = await connecting.timeout(const Duration(seconds: 5));
      channel.destroy();
      // Nobody listens within the time: the last failure.
      await listener.close();
      await expectLater(
        tomSecretsConnectToParent(
          TomSecretsUnixEnclaveTransport('${dir.path}/none.sock'),
          within: const Duration(milliseconds: 200),
          every: const Duration(milliseconds: 50),
        ),
        throwsA(anything),
      );
    });

    test('a transport is named vsock:<cid>:<port> or unix:<path>', () {
      expect(
        TomSecretsEnclaveTransport.parse('vsock:3:5005'),
        isA<TomSecretsVsockEnclaveTransport>()
            .having((t) => t.cid, 'cid', 3)
            .having((t) => t.port, 'port', 5005),
      );
      expect(
        TomSecretsEnclaveTransport.parse('unix:/tmp/x.sock'),
        isA<TomSecretsUnixEnclaveTransport>(),
      );
      expect(
        () => TomSecretsEnclaveTransport.parse('tcp:1.2.3.4:5'),
        throwsFormatException,
      );
    });
  });

  group('the Nitro Secure Module', () {
    test('the attestation request, the document answered, an error '
        'answered', () {
      final request = tomSecretsNsmAttestationRequest(
        publicKey: Uint8List.fromList([1, 2]),
        nonce: Uint8List.fromList([3]),
      );
      expect(request, [
        0xa1, 0x6b, ...utf8.encode('Attestation'), //
        0xa3,
        0x69, ...utf8.encode('user_data'), 0xf6,
        0x65, ...utf8.encode('nonce'), 0x41, 3,
        0x6a, ...utf8.encode('public_key'), 0x42, 1, 2,
      ]);
      expect(
        tomSecretsNsmAttestationDocument(
          Uint8List.fromList([
            0xa1, 0x6b, ...utf8.encode('Attestation'), //
            0xa1, 0x68, ...utf8.encode('document'), 0x43, 7, 8, 9,
          ]),
        ),
        [7, 8, 9],
      );
      expect(
        () => tomSecretsNsmAttestationDocument(
          Uint8List.fromList([
            0xa1, 0x65, ...utf8.encode('Error'), //
            0x6f, ...utf8.encode('InvalidArgument'),
          ]),
        ),
        throwsA(
          isA<TomSecretsNsmException>().having(
            (e) => e.message,
            'message',
            contains('InvalidArgument'),
          ),
        ),
      );
      expect(
        () => tomSecretsNsmAttestationDocument(Uint8List.fromList([0xff])),
        throwsA(isA<TomSecretsNsmException>()),
      );
    });
  });

  group('KMS\'s attested release', () {
    late TestNitroCa ca;
    late FakeNitroKms kms;
    setUp(() async {
      ca = TestNitroCa.create();
      kms = await FakeNitroKms.start(root: ca.pem, expectedPcrs: demoPcrs());
      addTearDown(kms.close);
    });

    TomAwsKmsKeyEncryptionKey key() => TomAwsKmsKeyEncryptionKey(
      id: 'tsm-sealed-state',
      kmsKeyId: FakeNitroKms.keyArn,
      region: _region,
      credentials: _credentials,
      endpoint: kms.endpoint,
    );

    test('the expected image gets the key wrapped to its own key pair; '
        'another image, the parent without an attestation and a key '
        'answered in the clear get nothing', () async {
      final dataKey = List.generate(32, (i) => i);
      final nsm = FakeNsm(ca, demoPcrs());
      final kek = TomSecretsNitroRecipientKek(kms: key(), nsm: nsm);
      final wrapped = await kek.wrap(dataKey, keyId: 'tsm-sealed-state:a');
      expect(kms.calls, ['Encrypt']);
      expect(await kek.unwrap(wrapped, keyId: 'tsm-sealed-state:a'), dataKey);
      expect(kms.calls.last, 'Decrypt:recipient');
      expect(nsm.attested, hasLength(1));
      // The parent's own Decrypt (no attestation): the key policy refuses.
      await expectLater(
        key().unwrap(wrapped, keyId: 'tsm-sealed-state:a'),
        throwsA(anything),
      );
      expect(kms.calls.last, 'Decrypt:refused');
      // Another image (another PCR0).
      nsm.pcrs = demoPcrs(image: 2);
      await expectLater(
        kek.unwrap(wrapped, keyId: 'tsm-sealed-state:a'),
        throwsA(anything),
      );
      expect(kms.calls.last, 'Decrypt:pcr');
      // The key policy updated to the new image: it gets the key.
      kms.expectedPcrs = demoPcrs(image: 2);
      expect(await kek.unwrap(wrapped, keyId: 'tsm-sealed-state:a'), dataKey);
      // Another binding of the data key.
      await expectLater(
        kek.unwrap(wrapped, keyId: 'tsm-sealed-state:b'),
        throwsA(anything),
      );
      expect(kms.calls.last, 'Decrypt:context');
      // A KMS that answers the key in the clear too.
      kms.plaintextToo = true;
      await expectLater(
        kek.unwrap(wrapped, keyId: 'tsm-sealed-state:a'),
        throwsA(
          isA<TomSecretsNitroException>().having(
            (e) => e.reason,
            'reason',
            'recipient',
          ),
        ),
      );
    });
  });

  test('a group member\'s state in an enclave: released only to the '
      'expected image, the clients its parent measures served, decided and '
      'audited inside, refused there, the state sealed again through the '
      'parent', () async {
    final ca = TestNitroCa.create();
    final kms = await FakeNitroKms.start(
      root: ca.pem,
      expectedPcrs: demoPcrs(),
    );
    addTearDown(kms.close);
    final env = {
      'AWS_ACCESS_KEY_ID': 'instance-role',
      'AWS_SECRET_ACCESS_KEY': 'demo-secret-of-instance-role',
      'AWS_SESSION_TOKEN': 'demo-session',
      'AWS_REGION': _region,
    };
    final mailbox = MemoryMailbox();
    final demoA = await Demo.create();
    final mbp = await demoA.start(
      transport: transport,
      host: 'mbp',
      keychain: TomInMemorySecretStore(),
      linkRelayFor: mailbox.client,
    );
    final adminA = await TomSecretsAdminClient.connect(
      demoA.runtime(transport),
      demoA.adminKey,
    );
    addTearDown(adminA.close);
    await adminA.unlock(primaryPassword);
    await adminA.request('relay.token.set', {
      'relay': 'tsm:https://relay.example',
      'token': mailbox.token,
    });
    await adminA.request('group.create', {
      'group': 'web-api',
      'vaults': ['team'],
      'relays': ['tsm:https://relay.example'],
    });
    final signer = DemoTokenSigner();
    await adminA.request('group.policy.set', {
      'group': 'web-api',
      'policy': {
        'rules': [
          {
            'platform': 'kubernetes',
            'match': {
              'issuer': demoClusterIssuer,
              'namespace': 'web',
              'serviceAccount': 'web-api',
            },
            'jwks': signer.keySet,
          },
        ],
        'maxMembers': 5,
        'sealedState': true,
      },
    });

    // The member, set up on the instance as any group member, seals its
    // state under the KMS key; the instance then keeps nothing in the clear.
    final demo = await Demo.create();
    final dataDir = '${demo.dir}/data';
    demo.bootstrap = TomSecretsBootstrap(
      hostKeys: 'file:${demoA.dir}/${tomSecretsGroupKeysPath('web-api')}',
      dataDirectory: dataDir,
    );
    final member = await demo.start(
      transport: transport,
      host: 'web-api-7f3k',
      linkRelayFor: mailbox.client,
      workloadEnvironment: env,
    );
    final admin = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    await admin.request('unlock');
    member.trust.approvers.add(
      TomSecretsRecordedApprover(
        device: 'mbp',
        approverKey: (await mbp.trust.approverKey()).publicKey,
        linkKey: (await mbp.trust.linkKey()).publicKey,
        tokenKey: Uint8List(32),
      ),
    );
    await member.writeTrust();
    final slot = await member.trust.slotKey();
    final request = await TomSecretsEnrollRequest.make(
      group: 'web-api',
      device: 'web-api-7f3k',
      identity: member.identityKey,
      approver: await member.trust.approverKey(),
      slotKey: slot.publicKey,
      platform: 'linux',
      versions: const {'service': 'test', 'protocol': 1, 'state': 1},
      created: DateTime.now().toUtc(),
    );
    slot.dispose();
    await adminA.request('group.enroll.answer', {
      'group': 'web-api',
      'request': request.toText(),
      'decision': 'approve',
    });
    await admin.request('reload');
    final store = 'file:${demo.dir}/sealed/web-api-7f3k.tsmstate';
    await admin.request('state.seal', {
      'to': 'aws:${FakeNitroKms.keyArn}',
      'store': store,
      'kmsEndpoint': '${kms.endpoint}',
    });
    final identity = List<int>.of(member.identityKey);
    final seq =
        ((await admin.request('status'))['audit']! as Map)['seq']! as int;
    await admin.close();
    await member.stop();
    Directory(dataDir).deleteSync(recursive: true);
    final sealed = File(store.substring(5)).readAsBytesSync();

    // The parent: the client endpoint in the member's runtime directory.
    final short = Directory.systemTemp.createTempSync('tsme');
    addTearDown(() => short.deleteSync(recursive: true));
    final channel = TomSecretsUnixEnclaveTransport('${short.path}/c.sock');
    final binding = _SwitchBinding();
    final events = <String>[];
    final parent = await TomSecretsEnclaveParent.listen(
      transport: channel,
      runtime: demo.runtime(transport),
      measurer: binding,
      start: TomSecretsEnclaveStart(
        dataDirectory: dataDir,
        sealedState: sealed,
        region: _region,
        kmsEndpoint: kms.endpoint,
        expectedPcrs: tomSecretsNitroPcrState(demoPcrs()),
      ),
      credentials: _credentials,
      log: (event, _) => events.add(event),
    );
    addTearDown(parent.close);

    Future<String?> get(String reference, {bool wait = true}) async {
      final c = await TomSecretsClient.connect(
        clientName: 'demo-client',
        environment: demo.clientEnvironment(),
        retryWindow: Duration.zero,
      );
      try {
        return (await c.get(reference, wait: wait)).text;
      } finally {
        await c.close();
      }
    }

    // No enclave yet: the parent says so on its status socket (`tsm status`
    // on the parent instance).
    final waiting = await tomSecretsReadEnclaveStatus(demo.runtime(transport));
    expect((waiting!['parent']! as Map)['connected'], isFalse);
    expect(waiting['error'], 'no_enclave');
    expect(waiting.containsKey('enclave'), isFalse);

    // No enclave yet: the parent has nothing to answer with.
    await expectLater(
      get('team/Api/Token'),
      throwsA(
        isA<TomSecretsClientException>().having(
          (e) => e.details['reason'],
          'reason',
          'enclave',
        ),
      ),
    );

    Future<TomSecretsEnclave> startEnclave(FakeNsm nsm) async =>
        TomSecretsEnclave.start(
          channel: await channel.connect(),
          nsm: nsm,
          scratch: '${short.path}/s',
          launch: (start, stores) => demo.start(
            transport: transport,
            host: 'web-api-7f3k',
            linkRelayFor: mailbox.client,
            workloadEnvironment: env,
            sealedStateInterval: const Duration(milliseconds: 200),
            refreshTick: const Duration(milliseconds: 300),
            // The service's own approvals and grants (the group's).
            policy: null,
            enclave: true,
            stateStoreFor: stores,
          ),
        );

    // Another image: KMS releases nothing, nothing is restored.
    await expectLater(
      startEnclave(FakeNsm(ca, demoPcrs(image: 2))),
      throwsA(
        isA<TomSecretsEnclaveRefused>()
            // What it runs, from its own attestation, and what was expected.
            .having(
              (e) => e.pcrs,
              'pcrs',
              startsWith('pcr0:${'12' * 48} pcr1:'),
            )
            .having(
              (e) => e.expected,
              'expected',
              tomSecretsNitroPcrState(demoPcrs()),
            )
            .having((e) => e.message, 'message', contains('enclave-policy')),
      ),
    );
    expect(kms.calls.last, 'Decrypt:pcr');
    expect(Directory(dataDir).existsSync(), isFalse);

    // The expected image: the key wrapped to the enclave's key pair, the
    // request through the parent (the KMS endpoint reached by its tcp
    // stream), the same device, unlocked in server mode.
    final nsm = FakeNsm(ca, demoPcrs());
    final enclave = await startEnclave(nsm);
    addTearDown(enclave.close);
    expect(kms.calls.last, 'Decrypt:recipient');
    expect(nsm.attested, hasLength(1));
    expect(enclave.service.identityKey, identity);
    expect(enclave.service.serverMode, isTrue);
    expect(enclave.service.isLocked, isFalse);
    // Its identity key came out of the state KMS released to this image
    // alone: kept and protected `measured`.
    expect(
      enclave.service.identityProtection,
      TomSecretsIdentityProtection.measured,
    );
    // The status its parent relays: the level, what it runs, never a vault
    // or repository name.
    final relayed = await tomSecretsReadEnclaveStatus(demo.runtime(transport));
    expect((relayed!['parent']! as Map)['connected'], isTrue);
    expect(
      (relayed['parent']! as Map)['expectedPcrs'],
      tomSecretsNitroPcrState(demoPcrs()),
    );
    final inside = (relayed['enclave']! as Map).cast<String, Object?>();
    expect(inside['mode'], 'server');
    expect(inside['locked'], isFalse);
    expect((inside['identity']! as Map)['kept'], 'measured');
    expect((inside['identity']! as Map)['protection'], 'measured');
    expect(
      ((inside['identity']! as Map)['enclave']! as Map)['pcrs'],
      tomSecretsNitroPcrState(demoPcrs()),
    );
    expect((inside['adminRisk']! as Map)['level'], 'measured');
    expect((inside['adminRisk']! as Map)['vaultCount'], 1);
    expect(inside.containsKey('stores'), isFalse);
    expect(inside.containsKey('control'), isFalse);
    expect(inside.containsKey('slotKey'), isFalse);
    expect(jsonEncode(relayed), isNot(contains('"team"')));
    expect(((inside['hostKeys']! as Map)).containsKey('locator'), isFalse);
    // It names what it runs; its key file expects no image yet.
    expect(enclave.service.enclaveStatus, {
      'pcrs': tomSecretsNitroPcrState(demoPcrs()),
      'expected': false,
    });
    expect(
      File(demo.runtime(transport).clientSocket).existsSync(),
      isTrue,
      reason: 'the parent\'s endpoint',
    );

    // A client of the parent, decided by the enclave: no grant yet, and
    // it asks not to wait, so the enclave refuses it at once.
    await expectLater(
      get('team/Api/Token', wait: false),
      throwsA(
        isA<TomSecretsClientException>().having(
          (e) => e.details['reason'],
          'reason',
          'approval_needed',
        ),
      ),
    );
    expect(binding.checks, greaterThan(0), reason: 'the binding re-checked');
    // The approver grants this program on every member of the group; the
    // enclave takes the group's key file up at its refresh and serves it.
    final self = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
    await adminA.request('grants.add', {
      'grant': {
        'host': 'group:web-api',
        'subject': self.kind == 'script'
            ? 'script ${self.interpreter} ${self.script}'
            : 'exe ${self.exe}',
        'secret': 'team/Api/Token',
        'decision': 'allow',
        'pin': 'off',
      },
    });
    String? served;
    final until = DateTime.now().add(const Duration(seconds: 30));
    while (served == null && DateTime.now().isBefore(until)) {
      try {
        served = await get('team/Api/Token', wait: false);
      } on TomSecretsClientException {
        await Future<void>.delayed(const Duration(milliseconds: 200));
      }
    }
    expect(served, 'demo-api-token');
    // A connection the parent no longer binds to its program.
    binding.problem = 'program';
    await expectLater(
      get('team/Api/Token'),
      throwsA(
        isA<TomSecretsClientException>().having(
          (e) => e.details['reason'],
          'reason',
          'unidentifiable',
        ),
      ),
    );
    binding.problem = null;
    // The audit is the enclave's: its chain went on from the member's.
    final records = await enclave.service.audit!.query(
      from: DateTime.now().toUtc().subtract(const Duration(hours: 1)),
      to: DateTime.now().toUtc().add(const Duration(hours: 1)),
    );
    final outcomes = [for (final r in records) r.outcome];
    expect(outcomes, contains('allowed'));
    expect(outcomes, contains('denied:approval_needed'));
    expect(
      enclave.service.audit!.seq,
      greaterThan(seq),
      reason: 'the same chain, continued',
    );

    // A change is sealed again, written by the parent into its store.
    int written() => events.where((e) => e == 'enclave_state_written').length;
    // The first seal after the start (the restored state changed at once).
    var end = DateTime.now().add(const Duration(seconds: 15));
    while (DateTime.now().isBefore(end) && written() == 0) {
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    await Future<void>.delayed(const Duration(milliseconds: 600));
    final count = written();
    final before = File(store.substring(5)).readAsBytesSync();
    enclave.service.trust.pins['demo-grant'] = 'a' * 64;
    await enclave.service.writeTrust();
    end = DateTime.now().add(const Duration(seconds: 15));
    while (DateTime.now().isBefore(end) && written() == count) {
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    expect(written(), greaterThan(count));
    expect(File(store.substring(5)).readAsBytesSync(), isNot(before));
    final reopened = TomSecretsSealedStateHeader.read(
      File(store.substring(5)).readAsBytesSync(),
    );
    expect(reopened.member, 'web-api-7f3k');

    // The approvers' expected enclave: the pipeline's enclave release
    // statements, taken into the group key file, and the key policy
    // written from it (protocol.md 6.11).
    final pipeline = await TomSecretsApproverKey.fromSeeds(
      List.filled(32, 21),
      List.filled(32, 22),
    );
    await adminA.request('group.releaseKey.set', {
      'group': 'web-api',
      'keyId': pipeline.keyId,
      'key': pipeline.publicKey.toJson(),
      'scope': {
        'programs': [tomSecretsEnclaveProgram],
      },
    });
    Future<Map<String, Object?>> release(int image, String version) =>
        TomSecretsRelease.sign(
          pipeline,
          id: 'tom-secrets-enclave-$version-nitro',
          program: tomSecretsEnclaveProgram,
          platform: tomSecretsEnclavePlatform,
          version: version,
          hash: tomSecretsNitroPcrState(demoPcrs(image: image)),
          scope: 'group:web-api',
          released: DateTime.now().toUtc(),
        );
    const role = 'arn:aws:iam::111122223333:role/tsm-enclave-parent';
    // A statement of a key the group does not know is refused.
    final stranger = await TomSecretsApproverKey.fromSeeds(
      List.filled(32, 23),
      List.filled(32, 24),
    );
    await expectLater(
      adminA.request('group.enclave.set', {
        'group': 'web-api',
        'kmsKey': FakeNitroKms.keyArn,
        'region': _region,
        'principal': role,
        'release': await TomSecretsRelease.sign(
          stranger,
          id: 'forged',
          program: tomSecretsEnclaveProgram,
          platform: tomSecretsEnclavePlatform,
          version: '9.9.9',
          hash: tomSecretsNitroPcrState(demoPcrs(image: 9)),
          released: DateTime.now().toUtc(),
        ),
      }),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.details['reason'],
          'reason',
          'release_unknown_key',
        ),
      ),
    );
    final set = await adminA.request('group.enclave.set', {
      'group': 'web-api',
      'kmsKey': FakeNitroKms.keyArn,
      'region': _region,
      'principal': role,
      'release': await release(1, '0.125.0'),
    });
    expect(
      (set['enclave']! as Map)['current'],
      tomSecretsNitroPcrState(demoPcrs()),
    );
    expect((set['enclave']! as Map)['currentVersion'], '0.125.0');
    // The enclave reads its key file again at its refresh (it has no admin
    // endpoint to be asked): it is an expected image.
    await enclave.service.refresh(force: true);
    expect(enclave.service.enclaveStatus, {
      'pcrs': tomSecretsNitroPcrState(demoPcrs()),
      'current': tomSecretsNitroPcrState(demoPcrs()),
      'currentVersion': '0.125.0',
      'expected': true,
    });

    // The key policy, read, planned from the key file's expectation and
    // written, with the approver's AWS identity.
    final kmsKey = TomAwsKmsKeyEncryptionKey(
      id: 'tsm-enclave-policy',
      kmsKeyId: FakeNitroKms.keyArn,
      region: _region,
      credentials: _credentials,
      endpoint: kms.endpoint,
    );
    Future<void> writePolicy() async {
      final e =
          (await adminA.request('group.enclave.get', {
                'group': 'web-api',
              }))['enclave']!
              as Map;
      final plan = await tomSecretsPlanEnclavePolicy(
        kms: kmsKey.call,
        kmsKey: '${e['kmsKey']}',
        principal: '${e['principal']}',
        current: tomSecretsNitroPcrsOfState('${e['current']}'),
        next: e['next'] == null
            ? null
            : tomSecretsNitroPcrsOfState('${e['next']}'),
      );
      expect(plan.changed, isTrue);
      // The account root's kms:* is named: IAM policies could decrypt.
      expect(plan.warnings, [contains('IAM policies')]);
      await plan.apply();
    }

    final wrapped = TomSecretsSealedStateHeader.read(
      File(store.substring(5)).readAsBytesSync(),
    );
    Future<bool> released(int image) async {
      try {
        await tomSecretsOpenSealedState(
          File(store.substring(5)).readAsBytesSync(),
          kek: TomSecretsNitroRecipientKek(
            kms: kmsKey,
            nsm: FakeNsm(ca, demoPcrs(image: image)),
          ),
        );
        return true;
      } on TomSecretsSealedStateException {
        return false;
      }
    }

    expect(wrapped.member, 'web-api-7f3k');
    await writePolicy();
    expect(kms.calls, containsAllInOrder(['GetKeyPolicy', 'PutKeyPolicy']));
    expect(await released(1), isTrue);
    expect(await released(2), isFalse);
    // An update: the next image's statement taken, both released while the
    // members are replaced.
    await adminA.request('group.enclave.set', {
      'group': 'web-api',
      'release': await release(2, '0.126.0'),
    });
    await writePolicy();
    expect(await released(1), isTrue);
    expect(await released(2), isTrue);
    // Finished: the next image is the current one, the old one refused.
    final finished = await adminA.request('group.enclave.set', {
      'group': 'web-api',
      'finish': true,
    });
    expect(
      (finished['enclave']! as Map)['current'],
      tomSecretsNitroPcrState(demoPcrs(image: 2)),
    );
    expect((finished['enclave']! as Map).containsKey('next'), isFalse);
    await writePolicy();
    expect(await released(1), isFalse);
    expect(await released(2), isTrue);
  });
}
