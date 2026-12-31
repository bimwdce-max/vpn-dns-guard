import 'package:flutter_test/flutter_test.dart';
import 'package:vpn_dns_guard/core/engine/leak_analyzer.dart';
import 'package:vpn_dns_guard/core/models/dns_models.dart';

void main() {
  const analyzer = LeakAnalyzer();

  NetworkSnapshot makeSnapshot({
    String platform = 'android',
    bool vpnActive = true,
    List<String> vpnInterfaces = const ['tun0'],
    List<String> systemDnsServers = const ['10.8.0.1'],
    bool privateDnsActive = true,
    String? privateDnsServerName = 'one.one.one.one',
    bool hasIpv6 = false,
    bool rootAvailable = false,
    bool rootFirewallActive = false,
  }) {
    return NetworkSnapshot(
      platform: platform,
      vpnActive: vpnActive,
      vpnInterfaces: vpnInterfaces,
      transportTypes: vpnActive ? const ['vpn', 'wifi'] : const ['wifi'],
      systemDnsServers: systemDnsServers,
      privateDnsActive: privateDnsActive,
      privateDnsServerName: privateDnsServerName,
      hasIpv6: hasIpv6,
      localIpv6Addresses: const [],
      rootAvailable: rootAvailable,
      rootFirewallActive: rootFirewallActive,
      foregroundGuardRunning: true,
      timestamp: DateTime(2026, 12, 31, 12, 0),
    );
  }

  group('LeakAnalyzer', () {
    test('reports safe with score 100 when VPN + encrypted DNS + clean resolver', () {
      final report = analyzer.analyze(
        snapshot: makeSnapshot(),
        ipv4Egress: const EgressIpInfo(
          ip: '198.51.100.10',
          isIpv6: false,
          country: 'Japan',
          countryCode: 'JP',
          isp: 'M247',
          asn: 'AS9009',
        ),
        ipv6Egress: null,
        detectedResolvers: const [
          DnsResolverNode(
            ip: '172.68.10.2',
            country: 'Japan',
            countryCode: 'JP',
            isp: 'Cloudflare, Inc.',
            asn: 'AS13335',
          ),
        ],
        dohDirectCheckOk: true,
        dohLatencyMs: 32,
      );

      expect(report.severity, LeakSeverity.safe);
      expect(report.score, 100);
      expect(
        report.findings.any((f) => f.id == 'dns_resolvers_clean'),
        isTrue,
      );
    });

    test('detects DNS leak when resolver country & ASN mismatch VPN egress', () {
      final report = analyzer.analyze(
        snapshot: makeSnapshot(privateDnsActive: false, privateDnsServerName: null),
        ipv4Egress: const EgressIpInfo(
          ip: '198.51.100.10',
          isIpv6: false,
          country: 'Japan',
          countryCode: 'JP',
          isp: 'M247',
          asn: 'AS9009',
        ),
        ipv6Egress: null,
        detectedResolvers: const [
          DnsResolverNode(
            ip: '202.96.128.86',
            country: 'China',
            countryCode: 'CN',
            isp: 'China Telecom',
            asn: 'AS4134',
          ),
        ],
        dohDirectCheckOk: true,
        dohLatencyMs: 45,
      );

      expect(report.severity, LeakSeverity.leaked);
      expect(report.score, lessThan(50));
      expect(
        report.findings.any((f) => f.id == 'dns_resolver_mismatch'),
        isTrue,
      );
    });

    test('detects IPv6 bypass leak when IPv6 egress differs from IPv4 VPN egress', () {
      final report = analyzer.analyze(
        snapshot: makeSnapshot(hasIpv6: true),
        ipv4Egress: const EgressIpInfo(
          ip: '198.51.100.10',
          isIpv6: false,
          country: 'United States',
          countryCode: 'US',
          isp: 'Mullvad VPN',
          asn: 'AS198093',
        ),
        ipv6Egress: const EgressIpInfo(
          ip: '240e:3b0:1234::1',
          isIpv6: true,
          country: 'China',
          countryCode: 'CN',
          isp: 'China Telecom',
          asn: 'AS4134',
        ),
        detectedResolvers: const [
          DnsResolverNode(
            ip: '1.1.1.1',
            country: 'United States',
            countryCode: 'US',
            isp: 'Cloudflare',
            asn: 'AS13335',
          ),
        ],
        dohDirectCheckOk: true,
        dohLatencyMs: 28,
      );

      expect(report.severity, LeakSeverity.leaked);
      expect(
        report.findings.any((f) => f.id == 'ipv6_leak_detected'),
        isTrue,
      );
    });

    test('warns on local LAN router DNS when VPN is active without encrypted DNS', () {
      final report = analyzer.analyze(
        snapshot: makeSnapshot(
          privateDnsActive: false,
          privateDnsServerName: null,
          systemDnsServers: const ['192.168.1.1'],
        ),
        ipv4Egress: const EgressIpInfo(
          ip: '198.51.100.10',
          isIpv6: false,
          country: 'Singapore',
          countryCode: 'SG',
          isp: 'DigitalOcean',
          asn: 'AS14061',
        ),
        ipv6Egress: null,
        detectedResolvers: const [
          DnsResolverNode(
            ip: '198.51.100.53',
            country: 'Singapore',
            countryCode: 'SG',
            isp: 'DigitalOcean',
            asn: 'AS14061',
          ),
        ],
        dohDirectCheckOk: true,
        dohLatencyMs: 40,
      );

      expect(report.severity, LeakSeverity.warning);
      expect(
        report.findings.any((f) => f.id == 'local_lan_dns_exposed'),
        isTrue,
      );
    });

    test('identifies private and link-local IPs accurately', () {
      expect(LeakAnalyzer.isLocalOrLanIp('192.168.1.1'), isTrue);
      expect(LeakAnalyzer.isLocalOrLanIp('10.0.0.1'), isTrue);
      expect(LeakAnalyzer.isLocalOrLanIp('172.16.0.1'), isTrue);
      expect(LeakAnalyzer.isLocalOrLanIp('172.31.255.1'), isTrue);
      expect(LeakAnalyzer.isLocalOrLanIp('fe80::1%wlan0'), isTrue);
      expect(LeakAnalyzer.isLocalOrLanIp('fd00::1'), isTrue);

      expect(LeakAnalyzer.isLocalOrLanIp('172.32.0.1'), isFalse);
      expect(LeakAnalyzer.isLocalOrLanIp('1.1.1.1'), isFalse);
      expect(LeakAnalyzer.isLocalOrLanIp('9.9.9.9'), isFalse);
    });
  });
}
