String? _origin(String url) {
  final uri = Uri.tryParse(url);
  if (uri == null ||
      !const {'https', 'http'}.contains(uri.scheme) ||
      uri.host.isEmpty ||
      uri.userInfo.isNotEmpty) {
    return null;
  }
  return uri.origin;
}

bool allowsWebMediaOrigin({
  required String requestOrigin,
  required String homeAssistantUrl,
  required String extraOrigins,
  String? proxyTargetOrigin,
  String? proxyOrigin,
}) {
  final requesting = _origin(requestOrigin);
  if (requesting == null) return false;
  final homeAssistant = _origin(homeAssistantUrl.trim());
  if (requesting == homeAssistant) return true;
  if (homeAssistant != null &&
      homeAssistant == proxyTargetOrigin &&
      requesting == proxyOrigin) {
    return true;
  }
  return extraOrigins
      .split(RegExp(r'[\s,]+'))
      .any((entry) => _origin(entry) == requesting);
}
