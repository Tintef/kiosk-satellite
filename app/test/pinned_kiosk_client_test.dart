import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:kiosk_satellite/core/kiosk_http_client.dart';

void main() {
  test('a peer request reaches only its configured certificate', () async {
    final cert = File('test/fixtures/tls/cert.pem');
    final pin = sha256
        .convert(
          base64Decode(
            cert
                .readAsLinesSync()
                .skip(1)
                .toList()
                .reversed
                .skip(1)
                .toList()
                .reversed
                .join(),
          ),
        )
        .toString();
    final context = SecurityContext()
      ..useCertificateChain(cert.path)
      ..usePrivateKey('test/fixtures/tls/key.pem');
    final server = await HttpServer.bindSecure(
      InternetAddress.loopbackIPv4,
      0,
      context,
    );
    addTearDown(() => server.close(force: true));
    final accepted = <String?>[];
    server.listen((request) async {
      accepted.add(request.headers.value(HttpHeaders.authorizationHeader));
      await request.response.close();
    });
    final uri = Uri.parse('https://127.0.0.1:${server.port}/');
    final good = pinnedKioskPeerClient(uri, pin);
    final bad = pinnedKioskPeerClient(uri, '0' * 64);
    addTearDown(good.close);
    addTearDown(bad.close);
    expect(
      (await good.get(
        uri,
        headers: {'authorization': 'Bearer test'},
      )).statusCode,
      200,
    );
    await expectLater(
      bad.get(uri, headers: {'authorization': 'Bearer test'}),
      throwsA(anyOf(isA<HandshakeException>(), isA<Exception>())),
    );
    expect(accepted, ['Bearer test']);
    expect(
      () => pinnedKioskPeerClient(uri.replace(scheme: 'http'), pin),
      throwsArgumentError,
    );
  });
}
