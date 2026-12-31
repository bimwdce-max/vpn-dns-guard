/// Active network probe service for public IPv4/IPv6 egress, multi-subdomain
/// recursive DNS resolver detection, and DoH endpoint verification.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import '../models/dns_models.dart';
import 'leak_analyzer.dart';

enum ScanPhase {
  idle,
  readingNetwork,
  checkingEgress,
  probingDnsResolvers,
  verifyingDoh,
  analyzing,
  completed;

  String get labelZh => switch (this) {
        ScanPhase.idle => '就绪',
        ScanPhase.readingNetwork => '正在读取 VPN 与系统网络接口...',
        ScanPhase.checkingEgress => '正在探测公网 IPv4 / IPv6 出口...',
        ScanPhase.probingDnsResolvers => '正在执行多子域 DNS 泄漏探测...',
        ScanPhase.verifyingDoh => '正在验证加密 DoH 通道可达性...',
        ScanPhase.analyzing => '正在综合分析泄漏风险...',
        ScanPhase.completed => '检测完成',
      };
}

class HttpProbeResponse {
  const HttpProbeResponse({required this.statusCode, required this.body});
  final int statusCode;
  final String body;
}

/// Abstract transport so probes can be fully unit-tested offline.
abstract class ProbeTransport {
  Future<HttpProbeResponse> get(
    Uri uri, {
    Map<String, String>? headers,
    Duration timeout = const Duration(seconds: 6),
  });

  Future<List<String>> lookupDomain(
    String host, {
    Duration timeout = const Duration(seconds: 4),
  });
}

class DefaultProbeTransport implements ProbeTransport {
  const DefaultProbeTransport();

  @override
  Future<HttpProbeResponse> get(
    Uri uri, {
    Map<String, String>? headers,
    Duration timeout = const Duration(seconds: 6),
  }) async {
    final client = HttpClient()..connectionTimeout = timeout;
    try {
      final request = await client.getUrl(uri).timeout(timeout);
      request.headers.set(HttpHeaders.userAgentHeader, 'VpnDnsGuard/1.0');
      headers?.forEach(request.headers.set);
      final response = await request.close().timeout(timeout);
      final body = await response.transform(utf8.decoder).join().timeout(timeout);
      return HttpProbeResponse(statusCode: response.statusCode, body: body);
    } finally {
      client.close(force: true);
    }
  }

  @override
  Future<List<String>> lookupDomain(
    String host, {
    Duration timeout = const Duration(seconds: 4),
  }) async {
    final addresses = await InternetAddress.lookup(host).timeout(timeout);
    return addresses.map((e) => e.address).toList();
  }
}

class DnsLeakProbeService {
  DnsLeakProbeService({
    ProbeTransport? transport,
    LeakAnalyzer? analyzer,
    Random? random,
  })  : _transport = transport ?? const DefaultProbeTransport(),
        _analyzer = analyzer ?? const LeakAnalyzer(),
        _random = random ?? Random.secure();

  final ProbeTransport _transport;
  final LeakAnalyzer _analyzer;
  final Random _random;

  Future<DnsLeakReport> runFullScan({
    required NetworkSnapshot snapshot,
    required DnsProviderPreset provider,
    void Function(ScanPhase phase)? onPhase,
  }) async {
    String? probeError;

    onPhase?.call(ScanPhase.checkingEgress);
    EgressIpInfo? ipv4Egress;
    EgressIpInfo? ipv6Egress;

    try {
      final results = await Future.wait([
        _probeIpv4Egress(),
        _probeIpv6Egress(),
      ]);
      ipv4Egress = results[0];
      ipv6Egress = results[1];
    } catch (e) {
      probeError = '出口 IP 探测异常：$e';
    }

    onPhase?.call(ScanPhase.probingDnsResolvers);
    var detectedResolvers = <DnsResolverNode>[];
    try {
      detectedResolvers = await _probeDnsResolvers();
    } catch (e) {
      probeError = probeError == null ? 'DNS 泄漏探测异常：$e' : '$probeError；$e';
    }

    onPhase?.call(ScanPhase.verifyingDoh);
    final dohResult = await _verifyDohEndpoint(provider.dohUrl);

    onPhase?.call(ScanPhase.analyzing);
    final report = _analyzer.analyze(
      snapshot: snapshot,
      ipv4Egress: ipv4Egress,
      ipv6Egress: ipv6Egress,
      detectedResolvers: detectedResolvers,
      dohDirectCheckOk: dohResult.ok,
      dohLatencyMs: dohResult.latencyMs,
      probeError: probeError,
    );

    onPhase?.call(ScanPhase.completed);
    return report;
  }

  Future<EgressIpInfo?> _probeIpv4Egress() async {
    try {
      final ipRes = await _transport.get(
        Uri.parse('https://api4.ipify.org?format=json'),
        timeout: const Duration(seconds: 5),
      );
      if (ipRes.statusCode == 200) {
        final ipMap = jsonDecode(ipRes.body);
        final ip = (ipMap is Map ? ipMap['ip'] : null)?.toString();
        if (ip != null && ip.isNotEmpty) {
          return await _enrichIpInfo(ip, isIpv6: false);
        }
      }
    } catch (_) {
      // Fallback to direct geo-ip endpoint below.
    }

    try {
      final geoRes = await _transport.get(
        Uri.parse('https://ipwho.is/'),
        timeout: const Duration(seconds: 5),
      );
      if (geoRes.statusCode == 200) {
        return _parseIpWhoIs(geoRes.body, forceIpv6: false);
      }
    } catch (_) {
      return null;
    }
    return null;
  }

  Future<EgressIpInfo?> _probeIpv6Egress() async {
    try {
      final ipRes = await _transport.get(
        Uri.parse('https://api6.ipify.org?format=json'),
        timeout: const Duration(seconds: 4),
      );
      if (ipRes.statusCode == 200) {
        final ipMap = jsonDecode(ipRes.body);
        final ip = (ipMap is Map ? ipMap['ip'] : null)?.toString();
        if (ip != null && ip.contains(':')) {
          return await _enrichIpInfo(ip, isIpv6: true);
        }
      }
    } catch (_) {
      // Expected when IPv6 is disabled or properly blocked by VPN.
    }
    return null;
  }

  Future<EgressIpInfo> _enrichIpInfo(String ip, {required bool isIpv6}) async {
    try {
      final res = await _transport.get(
        Uri.parse('https://ipwho.is/$ip'),
        timeout: const Duration(seconds: 5),
      );
      if (res.statusCode == 200) {
        final parsed = _parseIpWhoIs(res.body, forceIpv6: isIpv6);
        if (parsed != null) return parsed;
      }
    } catch (_) {
      // Return bare IP info if metadata service is unavailable.
    }
    return EgressIpInfo(ip: ip, isIpv6: isIpv6);
  }

  EgressIpInfo? _parseIpWhoIs(String body, {required bool forceIpv6}) {
    final decoded = jsonDecode(body);
    if (decoded is! Map) return null;
    final ip = decoded['ip']?.toString();
    if (ip == null || ip.isEmpty) return null;
    final connection = decoded['connection'];
    final isp = connection is Map ? connection['isp']?.toString() : null;
    final org = connection is Map ? connection['org']?.toString() : null;
    final asnVal = connection is Map ? connection['asn']?.toString() : null;
    return EgressIpInfo(
      ip: ip,
      isIpv6: forceIpv6 || ip.contains(':'),
      country: decoded['country']?.toString(),
      countryCode: decoded['country_code']?.toString(),
      isp: isp,
      org: org,
      asn: asnVal != null && asnVal.isNotEmpty ? 'AS$asnVal' : null,
    );
  }

  /// Triggers randomized OS-level DNS queries to a DNS leak collector so we
  /// observe the *real* recursive resolvers handling this device's DNS queries.
  Future<List<DnsResolverNode>> _probeDnsResolvers() async {
    final bashResolvers = await _probeViaBashWs();
    if (bashResolvers.isNotEmpty) return bashResolvers;

    // Fallback: direct resolver self-identification via Akamai whoami.
    return _probeViaAkamaiFallback();
  }

  Future<List<DnsResolverNode>> _probeViaBashWs() async {
    final testId = _generateRandomDigits(10);

    // Issue 6 parallel randomized lookups through the OS resolver stack.
    final lookupFutures = List.generate(6, (index) async {
      final host = '$index.$testId.bash.ws';
      try {
        await _transport.lookupDomain(
          host,
          timeout: const Duration(seconds: 3),
        );
      } catch (_) {
        // NXDOMAIN or timeout is fine; the authoritative NS still records the resolver.
      }
    });
    await Future.wait(lookupFutures);

    final res = await _transport.get(
      Uri.parse('https://bash.ws/dnsleak/test/$testId?json'),
      timeout: const Duration(seconds: 6),
    );
    if (res.statusCode != 200) return const [];

    final decoded = jsonDecode(res.body);
    if (decoded is! List) return const [];

    final seenIps = <String>{};
    final nodes = <DnsResolverNode>[];

    for (final entry in decoded) {
      if (entry is! Map) continue;
      if (entry['type']?.toString() != 'dns') continue;
      final ip = entry['ip']?.toString().trim() ?? '';
      if (ip.isEmpty || !seenIps.add(ip)) continue;

      nodes.add(
        DnsResolverNode(
          ip: ip,
          country: entry['country_name']?.toString(),
          countryCode: entry['country']?.toString(),
          isp: entry['asn']?.toString(),
          asn: entry['asn']?.toString(),
          source: 'bash.ws',
        ),
      );
    }

    return nodes;
  }

  Future<List<DnsResolverNode>> _probeViaAkamaiFallback() async {
    try {
      final ips = await _transport.lookupDomain(
        'whoami.akamai.net',
        timeout: const Duration(seconds: 4),
      );
      if (ips.isEmpty) return const [];
      final resolverIp = ips.first;
      final info = await _enrichIpInfo(
        resolverIp,
        isIpv6: resolverIp.contains(':'),
      );
      return [
        DnsResolverNode(
          ip: resolverIp,
          country: info.country,
          countryCode: info.countryCode,
          isp: info.displayOrg,
          asn: info.asn,
          source: 'akamai-whoami',
        ),
      ];
    } catch (_) {
      return const [];
    }
  }

  Future<({bool ok, int? latencyMs})> _verifyDohEndpoint(String dohUrl) async {
    final stopwatch = Stopwatch()..start();
    try {
      final baseUri = Uri.parse(dohUrl);
      final queryUri = baseUri.replace(
        queryParameters: {
          ...baseUri.queryParameters,
          'name': 'example.com',
          'type': 'A',
        },
      );
      final response = await _transport.get(
        queryUri,
        headers: const {'Accept': 'application/dns-json'},
        timeout: const Duration(seconds: 5),
      );
      stopwatch.stop();
      // Some strict RFC 8484 endpoints return 400/415 for dns-json while still
      // proving TLS + HTTP/2 reachability; 200 with JSON Answer is ideal.
      final reachable = response.statusCode == 200 ||
          response.statusCode == 400 ||
          response.statusCode == 415;
      return (ok: reachable, latencyMs: stopwatch.elapsedMilliseconds);
    } catch (_) {
      stopwatch.stop();
      return (ok: false, latencyMs: null);
    }
  }

  String _generateRandomDigits(int length) {
    final buffer = StringBuffer();
    for (var i = 0; i < length; i++) {
      buffer.write(_random.nextInt(10));
    }
    return buffer.toString();
  }
}
