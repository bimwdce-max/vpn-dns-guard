import 'dart:convert';
import 'dart:math';

import 'package:flutter_test/flutter_test.dart';
import 'package:vpn_dns_guard/core/engine/dns_leak_probe_service.dart';
import 'package:vpn_dns_guard/core/models/dns_models.dart';

class _FakeProbeTransport implements ProbeTransport {
  _FakeProbeTransport({
    this.bashWsShouldFail = false,
    this.ipv6Reachable = false,
  });

  final bool bashWsShouldFail;
  final bool ipv6Reachable;
  final List<String> lookedUpHosts = [];

  @override
  Future<HttpProbeResponse> get(
    Uri uri, {
    Map<String, String>? headers,
    Duration timeout = const Duration(seconds: 6),
  }) async {
    final host = uri.host;
    if (host == 'api4.ipify.org') {
      return HttpProbeResponse(
        statusCode: 200,
        body: jsonEncode({'ip': '198.51.100.25'}),
      );
    }
    if (host == 'api6.ipify.org') {
      if (!ipv6Reachable) {
        throw Exception('IPv6 unreachable');
      }
      return HttpProbeResponse(
        statusCode: 200,
        body: jsonEncode({'ip': '240e:3b0::1'}),
      );
    }
    if (host == 'ipwho.is') {
      if (uri.path.contains('240e:3b0::1')) {
        return HttpProbeResponse(
          statusCode: 200,
          body: jsonEncode({
            'ip': '240e:3b0::1',
            'country': 'China',
            'country_code': 'CN',
            'connection': {'isp': 'China Telecom', 'asn': 4134},
          }),
        );
      }
      if (uri.path.contains('1.1.1.1')) {
        return HttpProbeResponse(
          statusCode: 200,
          body: jsonEncode({
            'ip': '1.1.1.1',
            'country': 'Japan',
            'country_code': 'JP',
            'connection': {'isp': 'Cloudflare, Inc.', 'asn': 13335},
          }),
        );
      }
      return HttpProbeResponse(
        statusCode: 200,
        body: jsonEncode({
          'ip': '198.51.100.25',
          'country': 'Japan',
          'country_code': 'JP',
          'connection': {'isp': 'Mullvad VPN', 'asn': 198093},
        }),
      );
    }
    if (host == 'bash.ws') {
      if (bashWsShouldFail) {
        return const HttpProbeResponse(statusCode: 503, body: 'unavailable');
      }
      return HttpProbeResponse(
        statusCode: 200,
        body: jsonEncode([
          {'type': 'ip', 'ip': '198.51.100.25', 'country': 'JP'},
          {
            'type': 'dns',
            'ip': '172.68.10.5',
            'country': 'JP',
            'country_name': 'Japan',
            'asn': 'AS13335 Cloudflare, Inc.',
          },
        ]),
      );
    }
    if (host == 'cloudflare-dns.com') {
      return const HttpProbeResponse(
        statusCode: 200,
        body: '{"Status":0,"Answer":[{"data":"93.184.216.34"}]}',
      );
    }
    return const HttpProbeResponse(statusCode: 404, body: '');
  }

  @override
  Future<List<String>> lookupDomain(
    String host, {
    Duration timeout = const Duration(seconds: 4),
  }) async {
    lookedUpHosts.add(host);
    if (host == 'whoami.akamai.net') {
      return ['1.1.1.1'];
    }
    return ['127.0.0.1'];
  }
}

void main() {
  test('runFullScan executes multi-subdomain probe and verifies DoH', () async {
    final transport = _FakeProbeTransport();
    final service = DnsLeakProbeService(
      transport: transport,
      random: Random(42),
    );

    final phases = <ScanPhase>[];
    final snapshot = NetworkSnapshot.initial(platform: 'ios').copyWith(
      vpnActive: true,
      vpnInterfaces: const ['utun3'],
      privateDnsActive: true,
      privateDnsServerName: 'https://cloudflare-dns.com/dns-query',
    );

    final report = await service.runFullScan(
      snapshot: snapshot,
      provider: DnsProviderPreset.builtIn.first,
      onPhase: phases.add,
    );

    expect(report.severity, LeakSeverity.safe);
    expect(report.score, 100);
    expect(report.ipv4Egress?.ip, '198.51.100.25');
    expect(report.ipv6Egress, isNull);
    expect(report.detectedResolvers.length, 1);
    expect(report.detectedResolvers.first.ip, '172.68.10.5');
    expect(report.dohDirectCheckOk, isTrue);
    expect(transport.lookedUpHosts.length, 6);
    expect(phases, contains(ScanPhase.probingDnsResolvers));
    expect(phases.last, ScanPhase.completed);
  });

  test('falls back to Akamai whoami when bash.ws returns 503', () async {
    final transport = _FakeProbeTransport(
      bashWsShouldFail: true,
      ipv6Reachable: true,
    );
    final service = DnsLeakProbeService(
      transport: transport,
      random: Random(7),
    );

    final snapshot = NetworkSnapshot.initial(platform: 'android').copyWith(
      vpnActive: true,
      privateDnsActive: true,
      hasIpv6: true,
    );

    final report = await service.runFullScan(
      snapshot: snapshot,
      provider: DnsProviderPreset.builtIn.first,
    );

    expect(report.detectedResolvers.length, 1);
    expect(report.detectedResolvers.first.source, 'akamai-whoami');
    // IPv6 was reachable from CN while IPv4 was JP => IPv6 leak detected!
    expect(report.severity, LeakSeverity.leaked);
    expect(
      report.findings.any((f) => f.id == 'ipv6_leak_detected'),
      isTrue,
    );
  });
}
