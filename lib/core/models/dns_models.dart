/// Core data models for VPN DNS leak detection, network telemetry, and encrypted DNS presets.
library;

enum LeakSeverity {
  safe,
  warning,
  leaked,
  unknown;

  String get labelZh => switch (this) {
        LeakSeverity.safe => '安全 · 未发现泄漏',
        LeakSeverity.warning => '存在风险 · 建议加固',
        LeakSeverity.leaked => '检测到泄漏',
        LeakSeverity.unknown => '尚未检测',
      };
}

enum EncryptedDnsProtocol {
  doh,
  dot;

  String get label => switch (this) {
        EncryptedDnsProtocol.doh => 'DNS-over-HTTPS (DoH)',
        EncryptedDnsProtocol.dot => 'DNS-over-TLS (DoT)',
      };
}

enum IosOnDemandMode {
  always,
  wifiOnly;

  String get labelZh => switch (this) {
        IosOnDemandMode.always => '始终启用（Wi-Fi + 蜂窝网络）',
        IosOnDemandMode.wifiOnly => '仅在 Wi-Fi 下启用',
      };
}

class DnsProviderPreset {
  const DnsProviderPreset({
    required this.id,
    required this.name,
    required this.dohUrl,
    required this.dotHostname,
    required this.bootstrapIps,
    required this.description,
    required this.knownAsns,
    this.zeroLog = true,
  });

  final String id;
  final String name;
  final String dohUrl;
  final String dotHostname;
  final List<String> bootstrapIps;
  final String description;
  final List<String> knownAsns;
  final bool zeroLog;

  static const List<DnsProviderPreset> builtIn = [
    DnsProviderPreset(
      id: 'cloudflare',
      name: 'Cloudflare',
      dohUrl: 'https://cloudflare-dns.com/dns-query',
      dotHostname: 'one.one.one.one',
      bootstrapIps: ['1.1.1.1', '1.0.0.1', '2606:4700:4700::1111'],
      description: '全球低延迟，支持 DoH / DoT，承诺不出售查询日志',
      knownAsns: ['AS13335', '13335', 'CLOUDFLARE'],
      zeroLog: true,
    ),
    DnsProviderPreset(
      id: 'quad9',
      name: 'Quad9 (瑞士隐私)',
      dohUrl: 'https://dns.quad9.net/dns-query',
      dotHostname: 'dns.quad9.net',
      bootstrapIps: ['9.9.9.9', '149.112.112.112', '2620:fe::fe'],
      description: '瑞士非营利基金会运营，严格零日志并拦截恶意域名',
      knownAsns: ['AS19281', '19281', 'QUAD9', 'PCH'],
      zeroLog: true,
    ),
    DnsProviderPreset(
      id: 'mullvad',
      name: 'Mullvad DNS',
      dohUrl: 'https://dns.mullvad.net/dns-query',
      dotHostname: 'dns.mullvad.net',
      bootstrapIps: ['194.242.2.2', '2a07:e340::2'],
      description: '瑞典隐私 VPN 厂商提供的零日志加密 DNS',
      knownAsns: ['AS198093', '198093', 'MULLVAD', '31173'],
      zeroLog: true,
    ),
    DnsProviderPreset(
      id: 'adguard',
      name: 'AdGuard DNS',
      dohUrl: 'https://dns.adguard-dns.com/dns-query',
      dotHostname: 'dns.adguard-dns.com',
      bootstrapIps: ['94.140.14.14', '94.140.15.15', '2a10:50c0::ad1:ff'],
      description: '内置广告与追踪器过滤的加密 DNS 服务',
      knownAsns: ['AS211252', '211252', 'ADGUARD', 'DATACAMP'],
      zeroLog: true,
    ),
    DnsProviderPreset(
      id: 'google',
      name: 'Google Public DNS',
      dohUrl: 'https://dns.google/dns-query',
      dotHostname: 'dns.google',
      bootstrapIps: ['8.8.8.8', '8.8.4.4', '2001:4860:4860::8888'],
      description: '高可用全球公共加密 DNS，稳定性极佳',
      knownAsns: ['AS15169', '15169', 'GOOGLE'],
      zeroLog: false,
    ),
  ];

  static DnsProviderPreset byId(String id) {
    return builtIn.firstWhere(
      (preset) => preset.id == id,
      orElse: () => builtIn.first,
    );
  }
}

class NetworkSnapshot {
  const NetworkSnapshot({
    required this.platform,
    required this.vpnActive,
    required this.vpnInterfaces,
    required this.transportTypes,
    required this.systemDnsServers,
    required this.privateDnsActive,
    required this.privateDnsServerName,
    required this.hasIpv6,
    required this.localIpv6Addresses,
    required this.rootAvailable,
    required this.rootFirewallActive,
    required this.foregroundGuardRunning,
    required this.timestamp,
  });

  final String platform; // 'ios', 'android', 'other'
  final bool vpnActive;
  final List<String> vpnInterfaces;
  final List<String> transportTypes;
  final List<String> systemDnsServers;
  final bool privateDnsActive;
  final String? privateDnsServerName;
  final bool hasIpv6;
  final List<String> localIpv6Addresses;
  final bool rootAvailable;
  final bool rootFirewallActive;
  final bool foregroundGuardRunning;
  final DateTime timestamp;

  factory NetworkSnapshot.initial({String platform = 'other'}) {
    return NetworkSnapshot(
      platform: platform,
      vpnActive: false,
      vpnInterfaces: const [],
      transportTypes: const [],
      systemDnsServers: const [],
      privateDnsActive: false,
      privateDnsServerName: null,
      hasIpv6: false,
      localIpv6Addresses: const [],
      rootAvailable: false,
      rootFirewallActive: false,
      foregroundGuardRunning: false,
      timestamp: DateTime.now(),
    );
  }

  factory NetworkSnapshot.fromMap(Map<dynamic, dynamic> map) {
    List<String> toStringList(dynamic value) {
      if (value is List) {
        return value.map((e) => e.toString()).where((e) => e.isNotEmpty).toList();
      }
      return const [];
    }

    final rawTimestamp = map['timestampMs'];
    final timestamp = rawTimestamp is int
        ? DateTime.fromMillisecondsSinceEpoch(rawTimestamp)
        : DateTime.now();

    final serverName = map['privateDnsServerName']?.toString();

    return NetworkSnapshot(
      platform: map['platform']?.toString() ?? 'other',
      vpnActive: map['vpnActive'] == true,
      vpnInterfaces: toStringList(map['vpnInterfaces']),
      transportTypes: toStringList(map['transportTypes']),
      systemDnsServers: toStringList(map['systemDnsServers']),
      privateDnsActive: map['privateDnsActive'] == true,
      privateDnsServerName:
          (serverName == null || serverName.trim().isEmpty) ? null : serverName,
      hasIpv6: map['hasIpv6'] == true,
      localIpv6Addresses: toStringList(map['localIpv6Addresses']),
      rootAvailable: map['rootAvailable'] == true,
      rootFirewallActive: map['rootFirewallActive'] == true,
      foregroundGuardRunning: map['foregroundGuardRunning'] == true,
      timestamp: timestamp,
    );
  }

  NetworkSnapshot copyWith({
    String? platform,
    bool? vpnActive,
    List<String>? vpnInterfaces,
    List<String>? transportTypes,
    List<String>? systemDnsServers,
    bool? privateDnsActive,
    String? privateDnsServerName,
    bool? hasIpv6,
    List<String>? localIpv6Addresses,
    bool? rootAvailable,
    bool? rootFirewallActive,
    bool? foregroundGuardRunning,
    DateTime? timestamp,
  }) {
    return NetworkSnapshot(
      platform: platform ?? this.platform,
      vpnActive: vpnActive ?? this.vpnActive,
      vpnInterfaces: vpnInterfaces ?? this.vpnInterfaces,
      transportTypes: transportTypes ?? this.transportTypes,
      systemDnsServers: systemDnsServers ?? this.systemDnsServers,
      privateDnsActive: privateDnsActive ?? this.privateDnsActive,
      privateDnsServerName: privateDnsServerName ?? this.privateDnsServerName,
      hasIpv6: hasIpv6 ?? this.hasIpv6,
      localIpv6Addresses: localIpv6Addresses ?? this.localIpv6Addresses,
      rootAvailable: rootAvailable ?? this.rootAvailable,
      rootFirewallActive: rootFirewallActive ?? this.rootFirewallActive,
      foregroundGuardRunning:
          foregroundGuardRunning ?? this.foregroundGuardRunning,
      timestamp: timestamp ?? this.timestamp,
    );
  }

  bool get isIos => platform == 'ios';
  bool get isAndroid => platform == 'android';
}

class EgressIpInfo {
  const EgressIpInfo({
    required this.ip,
    required this.isIpv6,
    this.country,
    this.countryCode,
    this.isp,
    this.org,
    this.asn,
  });

  final String ip;
  final bool isIpv6;
  final String? country;
  final String? countryCode;
  final String? isp;
  final String? org;
  final String? asn;

  String get normalizedCountryCode => (countryCode ?? '').trim().toUpperCase();

  String get normalizedAsn {
    final raw = (asn ?? '').trim().toUpperCase();
    if (raw.isEmpty) return '';
    final match = RegExp(r'AS\d+').firstMatch(raw);
    if (match != null) return match.group(0)!;
    final digits = RegExp(r'\d+').firstMatch(raw);
    return digits != null ? 'AS${digits.group(0)}' : raw;
  }

  String get displayOrg =>
      (isp != null && isp!.isNotEmpty) ? isp! : (org ?? '未知运营商');
}

class DnsResolverNode {
  const DnsResolverNode({
    required this.ip,
    this.country,
    this.countryCode,
    this.isp,
    this.asn,
    this.hostname,
    this.source = 'probe',
  });

  final String ip;
  final String? country;
  final String? countryCode;
  final String? isp;
  final String? asn;
  final String? hostname;
  final String source;

  String get normalizedCountryCode => (countryCode ?? '').trim().toUpperCase();

  String get normalizedAsn {
    final raw = (asn ?? '').trim().toUpperCase();
    if (raw.isEmpty) return '';
    final match = RegExp(r'AS\d+').firstMatch(raw);
    if (match != null) return match.group(0)!;
    final digits = RegExp(r'\d+').firstMatch(raw);
    return digits != null ? 'AS${digits.group(0)}' : raw;
  }

  bool get isKnownEncryptedProvider {
    final haystack =
        '${isp ?? ''} ${asn ?? ''} ${hostname ?? ''} $ip'.toUpperCase();
    for (final preset in DnsProviderPreset.builtIn) {
      if (preset.bootstrapIps.contains(ip)) return true;
      for (final token in preset.knownAsns) {
        if (haystack.contains(token.toUpperCase())) return true;
      }
    }
    return haystack.contains('NEXTDNS') ||
        haystack.contains('CONTROLD') ||
        haystack.contains('OPENDNS') ||
        haystack.contains('CISCO');
  }
}

class LeakFinding {
  const LeakFinding({
    required this.id,
    required this.title,
    required this.detail,
    required this.severity,
    required this.recommendation,
  });

  final String id;
  final String title;
  final String detail;
  final LeakSeverity severity;
  final String recommendation;
}

class DnsLeakReport {
  const DnsLeakReport({
    required this.timestamp,
    required this.severity,
    required this.score,
    required this.networkSnapshot,
    required this.ipv4Egress,
    required this.ipv6Egress,
    required this.detectedResolvers,
    required this.dohDirectCheckOk,
    required this.dohLatencyMs,
    required this.findings,
    this.probeError,
  });

  final DateTime timestamp;
  final LeakSeverity severity;
  final int score;
  final NetworkSnapshot networkSnapshot;
  final EgressIpInfo? ipv4Egress;
  final EgressIpInfo? ipv6Egress;
  final List<DnsResolverNode> detectedResolvers;
  final bool dohDirectCheckOk;
  final int? dohLatencyMs;
  final List<LeakFinding> findings;
  final String? probeError;
}
