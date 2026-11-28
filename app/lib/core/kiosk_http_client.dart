import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';

import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';

import 'certificate_log.dart';

/// Kiosks use self-signed certificates without pairing or certificate checks.
/// This policy belongs only to kiosk traffic, never Home Assistant or downloads.
HttpClient kioskPeerHttpClient({
  bool requireTls = false,
}) => HttpOverrides.runWithHttpOverrides(() {
  final context = SecurityContext()
    ..minimumTlsProtocolVersion = TlsProtocolVersion.tls1_2;
  final client = HttpClient(context: context)
    ..connectionTimeout = const Duration(seconds: 6)
    ..badCertificateCallback = (cert, host, _) =>
        CertificateLog.dart('kiosk', host, cert, _peerReason);
  if (requireTls) {
    // WebSocket.connect follows redirects, so enforce TLS on every connection.
    client.connectionFactory = (target, proxyHost, proxyPort) {
      if (target.scheme != 'https') {
        throw StateError('Encrypted kiosk connections require HTTPS.');
      }
      // HttpClient upgrades proxy tunnels itself. Direct sockets need TLS here.
      if (proxyHost != null) return Socket.startConnect(proxyHost, proxyPort!);
      return SecureSocket.startConnect(
        target.host,
        target.port,
        context: context,
        onBadCertificate: (cert) =>
            CertificateLog.dart('kiosk', target.host, cert, _peerReason),
      );
    };
  }
  return client;
}, _KioskHttpOverrides());

http.Client kioskPeerClient() => IOClient(kioskPeerHttpClient());

String? kioskPeerFingerprint(String configured, String peerId) {
  if (peerId.isEmpty) return null;
  try {
    final decoded = jsonDecode(configured);
    final fingerprint = decoded is Map ? decoded[peerId] : null;
    return fingerprint is String &&
            RegExp(r'^[a-f0-9]{64}$').hasMatch(fingerprint)
        ? fingerprint
        : null;
  } on FormatException {
    return null;
  }
}

/// Use an independently verified certificate for the selected device ID.
/// Discovery controls where to dial, so even system-trusted certificates
/// cannot substitute for this peer's configured pin.
HttpClient pinnedKioskHttpClient(Uri endpoint, String fingerprint) {
  if (endpoint.scheme != 'https' ||
      endpoint.host.isEmpty ||
      endpoint.userInfo.isNotEmpty) {
    throw ArgumentError('Paired kiosks require HTTPS');
  }
  final context = SecurityContext()
    ..minimumTlsProtocolVersion = TlsProtocolVersion.tls1_2;
  bool accepts(X509Certificate certificate) {
    final now = DateTime.now();
    return now.isAfter(certificate.startValidity) &&
        now.isBefore(certificate.endValidity) &&
        sha256.convert(certificate.der).toString() == fingerprint;
  }

  return HttpOverrides.runWithHttpOverrides(() {
    final client = HttpClient(context: context);
    client.connectionTimeout = const Duration(seconds: 6);
    client.findProxy = (_) => 'DIRECT';
    client.badCertificateCallback = (certificate, _, _) => accepts(certificate);
    client.connectionFactory = (target, _, _) {
      if (target.origin != endpoint.origin) {
        throw const SocketException('Unexpected kiosk endpoint');
      }
      return SecureSocket.startConnect(
        target.host,
        target.port,
        context: context,
        onBadCertificate: accepts,
      );
    };
    return client;
  }, _KioskHttpOverrides());
}

http.Client pinnedKioskPeerClient(Uri endpoint, String fingerprint) =>
    IOClient(pinnedKioskHttpClient(endpoint, fingerprint));

class _KioskHttpOverrides extends HttpOverrides {}

const _peerReason = 'kiosks do not check each other\'s certificates';
