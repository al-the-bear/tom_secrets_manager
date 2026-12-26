// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The receiving side of a pairing on a machine being set up (part-sharing,
/// 1. Pairing): a new desktop's First run and `tsm pair` on a headless
/// machine (through the service's pairing mode). The machine makes fresh
/// trust material for the pairing, checks that it can be set up from the
/// bundle (the primary is in it, a `github:` primary with its token) and
/// refuses it otherwise, and keeps everything in memory: nothing is stored
/// until `TomSecretsFirstRun.runPaired` sets the machine up with the master
/// password.
library;

import 'dart:convert';
import 'dart:io';

import 'package:tom_secrets_client/admin.dart'
    show tomSecretsApprovalLinkProblem;

import 'enrollment.dart' show tomSecretsGroupOfKeyFile;
import 'host_keys.dart' show tomSecretsHostKeysPath;
import 'invitation_admission.dart' show TomSecretsRealmDeviceKeys;
import 'locator.dart';
import 'pairing.dart';
import 'relay.dart';
import 'relay_link.dart';
import 'server_realms.dart';
import 'trust.dart';

/// A pairing received by a machine being set up, held in memory until the
/// setup: the bundle, the approval-token key, and this machine's fresh
/// trust material (whose public keys the giving side recorded).
final class TomSecretsPairingReceipt {
  TomSecretsPairingReceipt._(
    this.received,
    this.trust, [
    this.ownTokens = const {},
    this.ownKeys,
    this.storeDevice,
  ]);

  /// **[D]** This machine's own keys for the giver's server realm
  /// (protocol.md 9.8), whose public halves it answered with; null when the
  /// giver's realm is no server realm.
  final TomSecretsRealmDeviceKeys? storeDevice;

  /// **[D]** The record this machine reaches the giver's server realm with
  /// (its address, client, realm, the pinned identity key and this
  /// machine's own store keys), or null when the realm is no server realm.
  TomSecretsServerRealm? get serverRealmRecord {
    final realm = bundle.giverKeys.serverRealm;
    final keys = storeDevice;
    if (realm == null || keys == null) return null;
    return TomSecretsServerRealm(
      repository: '${realm.client}/${realm.realm}',
      address: realm.address,
      client: realm.client,
      realm: realm.realm,
      serverIdentity: realm.identity,
      realmDevice: trust.device,
      realmKey: base64.encode(keys.approverSeeds),
    );
  }

  /// **[C]** The public keys this machine answered with (its relay link
  /// among them), or null.
  final TomSecretsPairingPeerKeys? ownKeys;

  /// **[C]** The relay link the two sides agreed on
  /// (`tomSecretsPairingLink`), or null.
  ({String relay, String linkId})? get link => ownKeys == null
      ? null
      : tomSecretsPairingLink(bundle.giverKeys, ownKeys!);

  /// The GitHub tokens this machine brought itself, by `owner/name` (a
  /// pairing through GitHub needs one before it starts, part-relay).
  final Map<String, String> ownTokens;

  /// What the pairing gave.
  final TomSecretsPairingReceived received;

  /// This machine's trust material, made for the pairing.
  final TomSecretsTrust trust;

  /// The giving device's name.
  String get giver => received.giver;

  /// The bundle.
  TomSecretsPairingBundle get bundle => received.bundle;

  /// The primary vault of the bundle (none in a server's bundle).
  TomSecretsPairingVault get primary =>
      bundle.vaults.firstWhere((v) => v.primary);

  /// Whether the machine pairs as a server in server mode (protocol.md
  /// 9.8): its bundle names its key file, never a vault.
  bool get server => bundle.forServer;

  /// The token pasted for [repository] (`owner/name`), else the one this
  /// machine brought itself ([ownTokens]), or null.
  TomSecretsPairingToken? tokenFor(String repository) =>
      bundle.tokens.where((t) => t.repository == repository).firstOrNull ??
      switch (ownTokens[repository]) {
        final token? => TomSecretsPairingToken(
          repository: repository,
          token: token,
        ),
        null => null,
      };
}

/// Why a bundle cannot set a machine up, or null when it can: the primary
/// must be in it, with its token when it is in a GitHub repository (in the
/// bundle, or one this machine holds itself for one of [ownTokens]).
String? tomSecretsPairingSetupProblem(
  TomSecretsPairingBundle bundle, {
  Set<String> ownTokens = const {},
}) {
  final primary = bundle.vaults.where((v) => v.primary).firstOrNull;
  if (primary == null) {
    return 'a new machine is set up from the primary vault, and the bundle '
        'does not carry it: pair again with the primary ticked';
  }
  final TomSecretsVaultLocator locator;
  try {
    locator = TomSecretsVaultLocator.parse(primary.locator);
  } on TomSecretsLocatorException catch (e) {
    return 'the primary\'s location cannot be read: ${e.message}';
  }
  // A primary on a tsm server (protocol.md 9.8): the giver names its server
  // realm, whose identity key this machine pins from the bundle.
  if (locator is TomSecretsTsmLocator) {
    final realm = bundle.giverKeys.serverRealm;
    if (realm == null || realm.realmLocator != locator.repositoryIdentity) {
      return 'the primary is on a tsm server, and the bundle names no '
          'server realm of it: pair from a newer device';
    }
  }
  if (locator case TomSecretsGitHubLocator(:final repositorySlug)
      when !bundle.tokens.any((t) => t.repository == repositorySlug) &&
          !ownTokens.contains(repositorySlug)) {
    return 'the primary is in $repositorySlug, and the bundle '
        'carries no GitHub token for this machine: paste one when pairing '
        'again';
  }
  return null;
}

/// Why a server's bundle cannot set up the server [device] in server mode
/// (protocol.md 9.8), or null when it can: it carries no vault at all (a
/// server never receives the primary's keys, nor any vault's), it names
/// the key file `hosts/<device>.tsmx` beside the primary, a token for that
/// file's repository when it is on GitHub (in the bundle, or one of
/// [ownTokens]), and the giving device's approver key (the server's first
/// approver, whose signature its key file needs).
String? tomSecretsServerPairingProblem(
  TomSecretsPairingBundle bundle, {
  required String device,
  Set<String> ownTokens = const {},
}) {
  final hostKeys = bundle.hostKeys;
  if (hostKeys == null) return 'the bundle is no server\'s bundle';
  if (bundle.vaults.isNotEmpty) {
    return 'a server\'s bundle carries no vault: it gets its vaults\' keys '
        'in its key file';
  }
  final TomSecretsVaultLocator locator;
  try {
    locator = TomSecretsVaultLocator.parse(hostKeys);
  } on TomSecretsLocatorException catch (e) {
    return 'the key file\'s location cannot be read: ${e.message}';
  }
  // A server paired into a server group (E1, protocol.md 6.27) reads the
  // group's key file.
  if (!hostKeys.endsWith('/${tomSecretsHostKeysPath(device)}') &&
      tomSecretsGroupOfKeyFile(hostKeys) == null) {
    return 'the key file is not ${tomSecretsHostKeysPath(device)} or a '
        'server group\'s hosts/groups/<group>.tsmx in its control location';
  }
  if (locator case TomSecretsGitHubLocator(:final repositorySlug)
      when !bundle.tokens.any((t) => t.repository == repositorySlug) &&
          !ownTokens.contains(repositorySlug)) {
    return 'the key file is in $repositorySlug, and the bundle carries no '
        'GitHub token for this machine: paste one when pairing again';
  }
  if (bundle.giverKeys.approverKey == null) {
    return 'the giving device does not approve: a server needs an approver';
  }
  return null;
}

/// Receives a pairing for a machine being set up as [device]: connects to
/// the giving machine's window at [address]:[port] with [code] — or, with
/// [relay], joins the pairing hosted there under the code's number
/// (part-relay; [ownTokens] are the GitHub tokens this machine holds itself,
/// by `owner/name`, which a pairing through GitHub needs) — answers with
/// the public keys of fresh trust material (made [now]) and [linkAddress],
/// the address this machine's approval link will listen on (the device
/// setting `approvalLink`), so the giving machine records it and opens the
/// link; **[C]** [linkRelay], a relay server (`tsm:<url>`) the approval
/// link may also go through, goes with a fresh link id (used when the
/// giving side names none, `tomSecretsPairingLink`); refuses a bundle it
/// cannot be set up from
/// ([tomSecretsPairingSetupProblem]). Stores nothing. Throws
/// [TomSecretsPairingException], and [ArgumentError] for a [linkAddress]
/// that is no approval link (`tomSecretsApprovalLinkProblem`).
Future<TomSecretsPairingReceipt> tomSecretsReceivePairingForSetup({
  String? address,
  int? port,
  TomSecretsRelay? relay,
  Map<String, String> ownTokens = const {},
  required TomSecretsPairingCode code,
  required String device,
  String? linkAddress,
  String? linkRelay,
  String? serviceKey,
  DateTime? now,
  Duration connectTimeout = const Duration(seconds: 10),
  bool server = false,
}) async {
  if (linkRelay != null && !tomSecretsIsLinkRelay(linkRelay)) {
    throw ArgumentError.value(linkRelay, 'linkRelay', 'not a relay server');
  }
  TomSecretsPairingPeerKeys? sent;
  if (relay == null && (address == null || port == null)) {
    throw ArgumentError('an address and port, or a relay');
  }
  if (linkAddress != null) {
    final problem = tomSecretsApprovalLinkProblem(linkAddress);
    if (problem != null) {
      throw ArgumentError.value(linkAddress, 'linkAddress', problem);
    }
  }
  final trust = TomSecretsTrust.create(device, now: now);
  TomSecretsRealmDeviceKeys? storeDevice;
  Future<TomSecretsPairingPeerKeys> keysFor(
    String _,
    TomSecretsPairingBundle bundle,
  ) async {
    final problem = server
        ? tomSecretsServerPairingProblem(
            bundle,
            device: device,
            ownTokens: ownTokens.keys.toSet(),
          )
        : tomSecretsPairingSetupProblem(
            bundle,
            ownTokens: ownTokens.keys.toSet(),
          );
    if (problem != null) throw TomSecretsPairingRefusal(problem);
    // A server realm (protocol.md 9.8): keys of this machine's own for the
    // store, which the giver lists in the realm's device lists.
    if (bundle.giverKeys.serverRealm != null && !server) {
      storeDevice = await TomSecretsRealmDeviceKeys.generate();
    }
    return sent = TomSecretsPairingPeerKeys(
      linkKey: (await trust.linkKey()).publicKey,
      approverKey: (await trust.approverKey()).publicKey,
      linkAddress: linkAddress,
      linkRelay: linkRelay == null
          ? null
          : TomSecretsRelayId.parse(linkRelay).text,
      linkId: linkRelay == null ? null : tomSecretsNewLinkId(),
      // The identity key of the service this machine will run, made in
      // its data directory before the pairing: the giving machine records
      // it with the device.
      serviceKey: serviceKey,
      // Format-2 vault files get a slot for this machine.
      slotKey: (await trust.slotKey()).publicKey.toBase64(),
      storeKeys: switch (storeDevice) {
        final keys? => TomSecretsPairingStoreKeys(
          approverKey: keys.approver.publicKey,
          slotKey: keys.slot.publicKey.toBase64(),
        ),
        null => null,
      },
    );
  }

  final received = relay != null
      ? await tomSecretsReceivePairingVia(
          relay,
          code: code,
          device: device,
          keysFor: keysFor,
          server: server,
        )
      : await tomSecretsReceivePairingAt(
          address!,
          port!,
          code: code,
          device: device,
          connectTimeout: connectTimeout,
          keysFor: keysFor,
          server: server,
        );
  // The realm it was paired into (protocol.md 6.15, 9.8): a new machine's
  // trust material takes the giver's realm uid before anything is signed.
  trust.recordRealm(received.bundle.giverKeys.realm);
  return TomSecretsPairingReceipt._(
    received,
    trust,
    Map.of(ownTokens),
    sent,
    storeDevice,
  );
}

/// Splits `host:port` (an IPv6 address in brackets: `[fd00::1]:47900`) as
/// the giving machine's Pairing screen shows it. Throws [FormatException].
(String host, int port) tomSecretsParsePairingAddress(String text) {
  final t = text.trim();
  final at = t.lastIndexOf(':');
  final port = at < 0 ? null : int.tryParse(t.substring(at + 1));
  if (at <= 0 || port == null || port < 1 || port > 65535) {
    throw FormatException('not an address and port (host:port): $text');
  }
  var host = t.substring(0, at);
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.substring(1, host.length - 1);
  }
  if (InternetAddress.tryParse(host) == null &&
      !RegExp(r'^[A-Za-z0-9.-]+$').hasMatch(host)) {
    throw FormatException('not a host name or address: $host');
  }
  return (host, port);
}
