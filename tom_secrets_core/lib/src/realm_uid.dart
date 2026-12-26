// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A realm's uid in its primary (protocol.md 6.15): the KDBX meta custom
/// data item `tsm.realm`, written once when the primary is created and
/// never added to a primary made before (a legacy realm, whose signed bytes
/// stay as they were).
library;

import 'package:tom_kdbx_store/tom_kdbx_store.dart';
import 'package:tom_secrets_age/tom_secrets_age.dart'
    show tomSecretsNewRealmUid, tomSecretsRealmUidPattern;

/// The meta custom-data key of the realm uid.
const String tomSecretsRealmUidKey = 'tsm.realm';

/// The realm uid [primary] carries, or null for a legacy realm (or a value
/// that is no uid).
String? tomSecretsRealmUidOf(KdbxFile primary) {
  final uid = primary.body.meta.customData[tomSecretsRealmUidKey];
  return uid != null && tomSecretsRealmUidPattern.hasMatch(uid) ? uid : null;
}

/// Gives the new primary [primary] a fresh realm uid and answers it. Throws
/// [StateError] for a primary that has one: a uid is never replaced.
String tomSecretsGiveRealmUid(KdbxFile primary) {
  if (primary.body.meta.customData.containsKey(tomSecretsRealmUidKey)) {
    throw StateError('the primary has a realm uid');
  }
  final uid = tomSecretsNewRealmUid();
  primary.body.meta.customData[tomSecretsRealmUidKey] = uid;
  return uid;
}
