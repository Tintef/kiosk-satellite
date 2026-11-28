import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart';

import '../remote/auth.dart';

class SharedTimerProof {
  static const header = 'x-kiosk-timer-proof';
  static const _ttl = Duration(minutes: 2);
  static final _random = Random.secure();

  final _seen = <String, int>{};

  static String? keyFor(String keys, String peer) {
    if (peer.isEmpty) return null;
    try {
      final decoded = jsonDecode(keys);
      final key = decoded is Map ? decoded[peer] : null;
      return key is String && RegExp(r'^[a-f0-9]{64}$').hasMatch(key)
          ? key
          : null;
    } on FormatException {
      return null;
    }
  }

  static String _digest(Map<String, Object?> body) =>
      sha256.convert(utf8.encode(jsonEncode(body))).toString();

  static String issue({
    required String key,
    required String path,
    required String receiver,
    required Map<String, Object?> body,
  }) => AuthStore('shared-timers:$key').issueToken(
    ttl: _ttl,
    claims: {
      'path': path,
      'recipient': receiver,
      'body': _digest(body),
      'nonce': base64Url.encode(
        List<int>.generate(16, (_) => _random.nextInt(256)),
      ),
    },
  );

  bool accept({
    required String proof,
    required String key,
    required String path,
    required String receiver,
    required Map<String, Object?> body,
  }) {
    if (receiver.isEmpty) return false;
    final claims = AuthStore('shared-timers:$key').claimsOf(proof);
    if (claims == null ||
        claims['path'] != path ||
        claims['recipient'] != receiver ||
        claims['body'] != _digest(body)) {
      return false;
    }
    final now = DateTime.now().millisecondsSinceEpoch;
    final expiry = claims['exp'] as int;
    final nonce = claims['nonce'];
    if (expiry > now + 2 * _ttl.inMilliseconds || nonce is! String) {
      return false;
    }
    _seen.removeWhere((_, expires) => expires <= now);
    if (_seen.length >= 4096 || _seen.containsKey(proof)) return false;
    _seen[proof] = expiry;
    return true;
  }
}
