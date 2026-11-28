import 'package:flutter_test/flutter_test.dart';
import 'package:kiosk_satellite/managers/voice_timers/shared_timer_proof.dart';

void main() {
  test('timer proofs bind the payload, route and paired receiver', () {
    final proofs = SharedTimerProof();
    final key = '42' * 32;
    const body = {'from': 'kitchen', 'id': 'one', 'action': 'pause'};
    const path = 'api/timers/shared/action';
    final proof = SharedTimerProof.issue(
      key: key,
      path: path,
      receiver: 'bedroom',
      body: body,
    );

    bool accept({
      String receiver = 'bedroom',
      String route = path,
      Map<String, Object?> payload = body,
      String? pairedKey,
    }) => proofs.accept(
      proof: proof,
      key: pairedKey ?? key,
      path: route,
      receiver: receiver,
      body: payload,
    );

    expect(accept(pairedKey: '53' * 32), isFalse);
    expect(accept(receiver: 'office'), isFalse);
    expect(accept(route: 'api/timers/shared'), isFalse);
    expect(accept(payload: {...body, 'action': 'dismiss'}), isFalse);
    expect(accept(), isTrue);
    expect(accept(), isFalse);
  });
}
