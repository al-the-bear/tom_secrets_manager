// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A device paired again under its name replaces its old record: one entry,
/// the second pairing's keys, and no history holding the first's keys; a
/// primary written before that (an entry per pairing, histories) is left
/// with one entry per device by `compact`; the grants and approval records
/// the device signed with its old approver key are forgotten, its
/// revocations kept. Demo data only.
library;

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/vaults.dart';

void main() {
  final first = DateTime.utc(2026, 12, 10, 9, 58);
  final second = DateTime.utc(2026, 12, 10, 10, 48);

  TomSecretsDeviceRecord record(DateTime at, String slot, String key) =>
      TomSecretsDeviceRecord(
        device: 'legiondary01',
        platform: 'windows',
        paired: at,
        pairedBy: 'mbp',
        keyIds: ['k-$key'],
        approverKeyId: 'approver-$key',
        outerKey: slot,
      );

  Iterable<KdbxEntry> entriesOf(KdbxFile file) => file.body.rootGroup.groups
      .firstWhere((g) => g.name.get() == tomSecretsProductGroup)
      .groups
      .firstWhere((g) => g.name.get() == tomSecretsDevicesGroup)
      .entries
      .where((e) => e.label == 'legiondary01');

  test('paired twice: one record, the second pairing\'s keys, no history '
      'with the first\'s, also after a save', () async {
    final v = DemoVault();
    final records = TomSecretsDeviceRecords(v.file)
      ..put(record(first, 'slot-old', 'old'));
    // Saved in between, as every pairing is: the next change would push a
    // history copy.
    final reread = await KdbxFormat().read(
      await v.file.save(),
      demoCredentials,
    );
    TomSecretsDeviceRecords(reread).put(record(second, 'slot-new', 'new'));
    final back = TomSecretsDeviceRecords(
      await KdbxFormat().read(await reread.save(), demoCredentials),
    );
    expect(back.list().where((r) => r.device == 'legiondary01'), hasLength(1));
    final r = back.byDevice('legiondary01')!;
    expect(r.outerKey, 'slot-new');
    expect(r.approverKeyId, 'approver-new');
    expect(r.keyIds, ['k-new']);
    final entries = entriesOf(back.file);
    expect(entries, hasLength(1));
    expect(entries.single.history, isEmpty);
    expect(records.compact(), isFalse);
  });

  test('a primary written before: an entry per pairing and histories, '
      'left with one entry without history by compact', () async {
    final v = DemoVault();
    final records = TomSecretsDeviceRecords(v.file)
      ..put(record(first, 'slot-old', 'old'));
    // A second entry of the same device (another copy's write, merged)
    // and an older state in the first one's history.
    final group = entriesOf(v.file).single.parent!;
    final extra = KdbxEntry.create(v.file, group);
    group.addEntry(extra);
    extra.label = 'legiondary01';
    extra.setString(const KdbxKey('tsm.paired'), PlainValue('$second'));
    extra.setString(const KdbxKey('tsm.slot-key'), PlainValue('slot-new'));
    final first0 = entriesOf(v.file).first;
    first0.history.add(KdbxEntry.create(v.file, group));
    expect(entriesOf(v.file), hasLength(2));

    expect(records.compact(), isTrue);
    final entries = entriesOf(v.file);
    expect(entries, hasLength(1));
    expect(entries.single.history, isEmpty);
    expect(records.byDevice('legiondary01')!.outerKey, 'slot-new');
    expect(records.compact(), isFalse, reason: 'nothing left to clean');
  });

  test('the grants and approval records a device signed are forgotten, its '
      'revocations kept, other approvers\' grants kept', () {
    final v = DemoVault();
    final grants = TomSecretsGrantsGroup(v.file);
    Map<String, Object?> grant(String id, String approver) => {
      'id': id,
      'host': 'legiondary01',
      'subject': 'exe C:\\tools\\backup.exe',
      'secret': 'db.main',
      'decision': 'allow',
      'created': '2026-12-10T10:00:00Z',
      'approver': approver,
      'signatures': const [],
    };
    grants
      ..write(
        'legiondary01',
        TomSecretsSignedKind.grant,
        grant('g-1', 'legiondary01'),
      )
      ..write('legiondary01', TomSecretsSignedKind.grant, grant('g-2', 'mbp'))
      ..write('bigbeast', TomSecretsSignedKind.approval, {
        'host': 'bigbeast',
        'code': 'ABCD-EFGH',
        'decision': 'allow',
        'approver': 'legiondary01',
        'created': '2026-12-10T10:00:00Z',
        'signatures': const [],
      })
      ..write('legiondary01', TomSecretsSignedKind.revocation, {
        'host': 'legiondary01',
        'grantId': 'g-2',
        'revoked': '2026-12-10T11:00:00Z',
        'approver': 'legiondary01',
        'signatures': const [],
      });
    expect(grants.forgetSignedBy('legiondary01'), 2);
    expect(
      [
        for (final g in grants.read('legiondary01', TomSecretsSignedKind.grant))
          g['id'],
      ],
      ['g-2'],
    );
    expect(grants.read('bigbeast', TomSecretsSignedKind.approval), isEmpty);
    expect(
      grants.read('legiondary01', TomSecretsSignedKind.revocation),
      hasLength(1),
    );
    expect(grants.forgetSignedBy('legiondary01'), 0);
  });
}
