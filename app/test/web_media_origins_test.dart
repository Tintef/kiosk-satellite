import 'package:flutter_test/flutter_test.dart';
import 'package:kiosk_satellite/managers/browser/web_media_origins.dart';

void main() {
  bool allowed(String origin, {String proxyTarget = 'http://ha.local:8123'}) =>
      allowsWebMediaOrigin(
        requestOrigin: origin,
        homeAssistantUrl: 'http://ha.local:8123',
        extraOrigins:
            'https://meet.example.net, https://phone.example.net:4000',
        proxyTargetOrigin: proxyTarget,
        proxyOrigin: 'http://127.0.0.1:2325',
      );

  test('matches only configured origins, including the active HA proxy', () {
    expect(allowed('http://ha.local:8123'), isTrue);
    expect(allowed('http://127.0.0.1:2325'), isTrue);
    expect(allowed('https://meet.example.net'), isTrue);
    expect(allowed('https://phone.example.net:4000'), isTrue);
  });

  test('refuses unrelated pages and mismatched schemes or ports', () {
    expect(allowed('null'), isFalse);
    expect(allowed('http://ha.local:8124'), isFalse);
    expect(allowed('http://meet.example.net'), isFalse);
    expect(allowed('https://meet.example.net.invalid'), isFalse);
    expect(allowed('https://phone.example.net'), isFalse);
    expect(
      allowed('http://127.0.0.1:2325', proxyTarget: 'http://custom.local'),
      isFalse,
    );
  });
}
