import 'dart:io';

import 'package:web_socket_channel/io.dart';
import 'package:web_socket_channel/web_socket_channel.dart';

WebSocketChannel connectGroundControlSocket(Uri uri) {
  if (uri.scheme != 'wss' || uri.host.isEmpty || uri.userInfo.isNotEmpty) {
    throw ArgumentError('Ground Control requires an HTTPS address');
  }
  final endpoint = uri.replace(scheme: 'https');
  final context = SecurityContext(withTrustedRoots: true);
  final client = HttpClient(context: context)
    // The dashboard's Ignore SSL errors setting must not apply here.
    ..badCertificateCallback = null
    ..findProxy = ((_) => 'DIRECT')
    ..connectionFactory = (target, _, _) {
      // WebSocket.connect follows redirects. Keep even redirected
      // requests on the configured HTTPS origin.
      if (target.origin != endpoint.origin) {
        throw const SocketException('Unexpected Ground Control endpoint');
      }
      return SecureSocket.startConnect(
        target.host,
        target.port,
        context: context,
      );
    };
  final channel = IOWebSocketChannel.connect(
    uri,
    customClient: client,
    connectTimeout: const Duration(seconds: 8),
  );
  channel.ready.then(
    (_) => client.close(),
    onError: (Object _) => client.close(force: true),
  );
  return channel;
}
