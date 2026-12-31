/// Models for companion guard settings and security audit logs.
library;

import 'dart:convert';
import 'dns_models.dart';

enum GuardEventType {
  vpnConnected,
  vpnDisconnected,
  dnsChanged,
  leakDetected,
  protectionEnabled,
  protectionDisabled,
  firewallUpdated,
  scanCompleted,
  error,
}

class GuardLogEntry {
  const GuardLogEntry({
    required this.id,
    required this.timestamp,
    required this.type,
    required this.severity,
    required this.title,
    required this.message,
  });

  final String id;
  final DateTime timestamp;
  final GuardEventType type;
  final LeakSeverity severity;
  final String title;
  final String message;
}

class GuardSettings {
  const GuardSettings({
    this.selectedProviderId = 'cloudflare',
    this.customDohUrl = '',
    this.customDotHost = '',
    this.customBootstrapIps = const [],
    this.protocol = EncryptedDnsProtocol.doh,
    this.iosOnDemandMode = IosOnDemandMode.always,
    this.alertOnVpnDrop = true,
    this.alertOnDnsChange = true,
    this.autoScanOnNetworkChange = false,
    this.blockIpv6InRootFirewall = true,
    this.allowDotInRootFirewall = true,
  });

  final String selectedProviderId;
  final String customDohUrl;
  final String customDotHost;
  final List<String> customBootstrapIps;
  final EncryptedDnsProtocol protocol;
  final IosOnDemandMode iosOnDemandMode;
  final bool alertOnVpnDrop;
  final bool alertOnDnsChange;
  final bool autoScanOnNetworkChange;
  final bool blockIpv6InRootFirewall;
  final bool allowDotInRootFirewall;

  bool get isCustomProvider => selectedProviderId == 'custom';

  DnsProviderPreset get activeProvider {
    if (isCustomProvider) {
      return DnsProviderPreset(
        id: 'custom',
        name: '自定义加密 DNS',
        dohUrl: customDohUrl.trim().isNotEmpty
            ? customDohUrl.trim()
            : DnsProviderPreset.builtIn.first.dohUrl,
        dotHostname: customDotHost.trim().isNotEmpty
            ? customDotHost.trim()
            : DnsProviderPreset.builtIn.first.dotHostname,
        bootstrapIps: customBootstrapIps.isNotEmpty
            ? customBootstrapIps
            : DnsProviderPreset.builtIn.first.bootstrapIps,
        description: '用户自定义的 DoH / DoT 解析服务',
        knownAsns: const [],
      );
    }
    return DnsProviderPreset.byId(selectedProviderId);
  }

  GuardSettings copyWith({
    String? selectedProviderId,
    String? customDohUrl,
    String? customDotHost,
    List<String>? customBootstrapIps,
    EncryptedDnsProtocol? protocol,
    IosOnDemandMode? iosOnDemandMode,
    bool? alertOnVpnDrop,
    bool? alertOnDnsChange,
    bool? autoScanOnNetworkChange,
    bool? blockIpv6InRootFirewall,
    bool? allowDotInRootFirewall,
  }) {
    return GuardSettings(
      selectedProviderId: selectedProviderId ?? this.selectedProviderId,
      customDohUrl: customDohUrl ?? this.customDohUrl,
      customDotHost: customDotHost ?? this.customDotHost,
      customBootstrapIps: customBootstrapIps ?? this.customBootstrapIps,
      protocol: protocol ?? this.protocol,
      iosOnDemandMode: iosOnDemandMode ?? this.iosOnDemandMode,
      alertOnVpnDrop: alertOnVpnDrop ?? this.alertOnVpnDrop,
      alertOnDnsChange: alertOnDnsChange ?? this.alertOnDnsChange,
      autoScanOnNetworkChange:
          autoScanOnNetworkChange ?? this.autoScanOnNetworkChange,
      blockIpv6InRootFirewall:
          blockIpv6InRootFirewall ?? this.blockIpv6InRootFirewall,
      allowDotInRootFirewall:
          allowDotInRootFirewall ?? this.allowDotInRootFirewall,
    );
  }

  Map<String, dynamic> toJson() => {
        'selectedProviderId': selectedProviderId,
        'customDohUrl': customDohUrl,
        'customDotHost': customDotHost,
        'customBootstrapIps': customBootstrapIps,
        'protocol': protocol.name,
        'iosOnDemandMode': iosOnDemandMode.name,
        'alertOnVpnDrop': alertOnVpnDrop,
        'alertOnDnsChange': alertOnDnsChange,
        'autoScanOnNetworkChange': autoScanOnNetworkChange,
        'blockIpv6InRootFirewall': blockIpv6InRootFirewall,
        'allowDotInRootFirewall': allowDotInRootFirewall,
      };

  String encode() => jsonEncode(toJson());

  factory GuardSettings.fromJson(Map<String, dynamic> json) {
    final rawIps = json['customBootstrapIps'];
    final ips = rawIps is List
        ? rawIps.map((e) => e.toString()).where((e) => e.isNotEmpty).toList()
        : const <String>[];

    return GuardSettings(
      selectedProviderId:
          json['selectedProviderId']?.toString() ?? 'cloudflare',
      customDohUrl: json['customDohUrl']?.toString() ?? '',
      customDotHost: json['customDotHost']?.toString() ?? '',
      customBootstrapIps: ips,
      protocol: EncryptedDnsProtocol.values.firstWhere(
        (e) => e.name == json['protocol'],
        orElse: () => EncryptedDnsProtocol.doh,
      ),
      iosOnDemandMode: IosOnDemandMode.values.firstWhere(
        (e) => e.name == json['iosOnDemandMode'],
        orElse: () => IosOnDemandMode.always,
      ),
      alertOnVpnDrop: json['alertOnVpnDrop'] != false,
      alertOnDnsChange: json['alertOnDnsChange'] != false,
      autoScanOnNetworkChange: json['autoScanOnNetworkChange'] == true,
      blockIpv6InRootFirewall: json['blockIpv6InRootFirewall'] != false,
      allowDotInRootFirewall: json['allowDotInRootFirewall'] != false,
    );
  }

  static GuardSettings decodeOrDefault(String? raw) {
    if (raw == null || raw.trim().isEmpty) return const GuardSettings();
    try {
      final decoded = jsonDecode(raw);
      if (decoded is Map<String, dynamic>) {
        return GuardSettings.fromJson(decoded);
      }
    } catch (_) {
      // Fallback to default settings if persisted JSON is malformed.
    }
    return const GuardSettings();
  }
}
