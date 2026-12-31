import 'dart:async';
import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:vpn_dns_guard/core/bridge/native_guard_bridge.dart';
import 'package:vpn_dns_guard/core/engine/dns_leak_probe_service.dart';
import 'package:vpn_dns_guard/core/models/dns_models.dart';
import 'package:vpn_dns_guard/core/models/guard_models.dart';
import 'package:vpn_dns_guard/core/state/guard_controller.dart';
import 'package:vpn_dns_guard/main.dart';

class _FakeBridge implements GuardBridge {
  final StreamController<NativeGuardEvent> eventController =
      StreamController<NativeGuardEvent>.broadcast();

  NetworkSnapshot currentSnapshot = NetworkSnapshot(
    platform: 'android',
    vpnActive: true,
    vpnInterfaces: const ['tun0'],
    transportTypes: const ['vpn', 'wifi'],
    systemDnsServers: const ['10.8.0.1'],
    privateDnsActive: true,
    privateDnsServerName: 'one.one.one.one',
    hasIpv6: false,
    localIpv6Addresses: const [],
    rootAvailable: true,
    rootFirewallActive: false,
    foregroundGuardRunning: false,
    timestamp: DateTime(2026, 12, 31, 12, 0),
  );

  String? storedJson;
  final List<String> sentAlerts = [];

  @override
  Stream<NativeGuardEvent> get events => eventController.stream;

  @override
  Future<NetworkSnapshot> getNetworkSnapshot() async => currentSnapshot;

  @override
  Future<bool> startGuardService(GuardSettings settings) async {
    currentSnapshot = currentSnapshot.copyWith(foregroundGuardRunning: true);
    return true;
  }

  @override
  Future<bool> stopGuardService() async {
    currentSnapshot = currentSnapshot.copyWith(foregroundGuardRunning: false);
    return true;
  }

  @override
  Future<NativeActionResult> applyIosEncryptedDns({
    required DnsProviderPreset provider,
    required EncryptedDnsProtocol protocol,
    required IosOnDemandMode onDemandMode,
  }) async {
    return const NativeActionResult(
      success: true,
      isEnabledInSystem: true,
      message: '已写入',
    );
  }

  @override
  Future<NativeActionResult> removeIosEncryptedDns() async {
    return const NativeActionResult(success: true, message: '已移除');
  }

  @override
  Future<bool> openSystemDnsSettings() async => true;

  @override
  Future<bool> openSystemVpnSettings() async => true;

  @override
  Future<bool> checkRootAccess() async => true;

  @override
  Future<NativeActionResult> applyRootFirewall({
    required bool enable,
    required bool blockIpv6,
    required bool allowDot,
  }) async {
    currentSnapshot = currentSnapshot.copyWith(rootFirewallActive: enable);
    return NativeActionResult(
      success: true,
      firewallActive: enable,
      message: enable ? 'Root 防火墙已开启' : 'Root 防火墙已关闭',
    );
  }

  @override
  Future<bool> sendAlertNotification({
    required String title,
    required String body,
    bool critical = true,
  }) async {
    sentAlerts.add('$title: $body');
    return true;
  }

  @override
  Future<String?> loadSettingsJson() async => storedJson;

  @override
  Future<bool> saveSettingsJson(String json) async {
    storedJson = json;
    return true;
  }
}

class _StubTransport implements ProbeTransport {
  @override
  Future<HttpProbeResponse> get(
    Uri uri, {
    Map<String, String>? headers,
    Duration timeout = const Duration(seconds: 6),
  }) async {
    if (uri.host == 'api4.ipify.org') {
      return HttpProbeResponse(
        statusCode: 200,
        body: jsonEncode({'ip': '203.0.113.5'}),
      );
    }
    if (uri.host == 'ipwho.is') {
      return HttpProbeResponse(
        statusCode: 200,
        body: jsonEncode({
          'ip': '203.0.113.5',
          'country': 'Singapore',
          'country_code': 'SG',
          'connection': {'isp': 'Cloudflare', 'asn': 13335},
        }),
      );
    }
    if (uri.host == 'bash.ws') {
      return HttpProbeResponse(
        statusCode: 200,
        body: jsonEncode([
          {
            'type': 'dns',
            'ip': '1.1.1.1',
            'country': 'SG',
            'country_name': 'Singapore',
            'asn': 'AS13335 Cloudflare',
          },
        ]),
      );
    }
    if (uri.host == 'cloudflare-dns.com') {
      return const HttpProbeResponse(statusCode: 200, body: '{"Status":0}');
    }
    throw Exception('unreachable');
  }

  @override
  Future<List<String>> lookupDomain(
    String host, {
    Duration timeout = const Duration(seconds: 4),
  }) async =>
      ['1.1.1.1'];
}

void main() {
  testWidgets('renders dashboard, runs leak scan, and alerts on VPN drop',
      (WidgetTester tester) async {
    final bridge = _FakeBridge();
    final controller = GuardController(
      bridge: bridge,
      probeService: DnsLeakProbeService(transport: _StubTransport()),
    );

    await tester.pumpWidget(VpnDnsGuardApp(controller: controller));
    await tester.pumpAndSettle();

    expect(find.text('VPN DNS Guard'), findsOneWidget);
    expect(find.text('VPN 已连'), findsOneWidget);
    expect(find.text('立即检测 DNS / IPv6 泄漏'), findsOneWidget);

    // Run a leak scan from Dashboard CTA
    await tester.tap(find.text('立即检测 DNS / IPv6 泄漏'));
    await tester.pumpAndSettle();

    expect(find.text('203.0.113.5'), findsOneWidget);
    expect(find.text('1.1.1.1'), findsOneWidget);

    // Simulate VPN disconnect event from native layer
    bridge.eventController.add(
      NativeGuardEvent(
        eventType: 'networkSnapshot',
        snapshot: bridge.currentSnapshot.copyWith(
          vpnActive: false,
          vpnInterfaces: const [],
          privateDnsActive: false,
          privateDnsServerName: null,
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('VPN 未连'), findsOneWidget);
    expect(bridge.sentAlerts, isNotEmpty);

    // Switch to Logs tab and verify disconnect event is logged
    await tester.tap(find.text('监控日志'));
    await tester.pumpAndSettle();
    expect(find.text('VPN 隧道已断开'), findsOneWidget);

    controller.dispose();
    await bridge.eventController.close();
  });
}
