// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The drain (protocol.md 6.31): on `SIGTERM` the service stops
/// taking connections and lets the requests open on its connections finish
/// for up to 10 seconds, then stops; a second `SIGTERM` stops at once.
/// Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:async';

import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

void main() {
  /// A locked service with a subscribed admin, and a client whose `get`
  /// waits for the unlock: an open request.
  Future<
    ({
      TomSecretsService service,
      TomSecretsAdminClient admin,
      Future<TomSecretValue> answer,
      Demo demo,
    })
  >
  waiting() async {
    final demo = await Demo.create();
    final service = await demo.start();
    final admin = await TomSecretsAdminClient.connect(
      demo.runtime(),
      demo.adminKey,
    );
    addTearDown(admin.close);
    await admin.request('subscribe');
    final needed = admin.events.firstWhere((e) => e['op'] == 'unlock_needed');
    final client = await TomSecretsClient.connect(
      environment: demo.clientEnvironment(),
    );
    addTearDown(client.close);
    final answer = client.get('primary/Db/Main');
    await needed;
    return (service: service, admin: admin, answer: answer, demo: demo);
  }

  Future<Object?> connectError(Demo demo) async {
    try {
      // No retry window: the probe asks whether the endpoint is closed now
      // (a program's client would try again for its window).
      final c = await TomSecretsClient.connect(
        environment: demo.clientEnvironment(),
        retryWindow: Duration.zero,
      );
      await c.close();
      return null;
    } on TomSecretsClientException catch (e) {
      return e.kind;
    }
  }

  test('a drain takes no new connection; the open request finishes and the '
      'service stops then, not later', () async {
    final w = await waiting();
    final watch = Stopwatch()..start();
    final drained = w.service.drain(within: const Duration(seconds: 8));
    await Future<void>.delayed(const Duration(milliseconds: 200));
    expect(w.service.draining, isTrue);
    expect(await connectError(w.demo), TomSecretsErrorKind.notRunning);
    // The open request finishes on its connection: the unlock answers it.
    await w.admin.unlock(primaryPassword);
    expect((await w.answer).text, 'demo-db-pw');
    await drained.timeout(const Duration(seconds: 4));
    expect(watch.elapsed, lessThan(const Duration(seconds: 4)));
    await w.service.done.timeout(const Duration(seconds: 1));
  });

  test('a request still open when the drain time ends is cut; the service '
      'stops', () async {
    final w = await waiting();
    final cut = expectLater(
      w.answer,
      throwsA(
        isA<TomSecretsClientException>().having(
          (e) => e.kind,
          'kind',
          TomSecretsErrorKind.notRunning,
        ),
      ),
    );
    final watch = Stopwatch()..start();
    await w.service.drain(within: const Duration(seconds: 1));
    expect(watch.elapsed, greaterThanOrEqualTo(const Duration(seconds: 1)));
    expect(watch.elapsed, lessThan(const Duration(seconds: 5)));
    await cut;
  });

  test('a second drain while it drains stops at once', () async {
    final w = await waiting();
    final cut = expectLater(
      w.answer,
      throwsA(isA<TomSecretsClientException>()),
    );
    final first = w.service.drain(within: const Duration(seconds: 20));
    await Future<void>.delayed(const Duration(milliseconds: 200));
    final watch = Stopwatch()..start();
    await w.service.drain();
    expect(watch.elapsed, lessThan(const Duration(seconds: 3)));
    await first.timeout(const Duration(seconds: 3));
    await cut;
  });
}
