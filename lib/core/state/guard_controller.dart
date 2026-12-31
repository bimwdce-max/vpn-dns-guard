/// Central state controller coordinating native telemetry, leak scans,
/// encrypted DNS setup, Android foreground/root guard, and audit logging.
library;

import 'dart:async';

import 'package:flutter/foundation.dart';

import '../bridge/native_guard_bridge.dart';
import '../engine/dns_leak_probe_service.dart';
import '../models/dns_models.dart';
import '../models/guard_models.dart';

class GuardController extends ChangeNotifier {
  GuardController({
    GuardBridge? bridge,
    DnsLeakProbeService? probeService,
  })  : _bridge = bridge ?? NativeGuardBridge(),
        _probeService = probeService ?? DnsLeakProbeService();

  final GuardBridge _bridge;
  final DnsLeakProbeService _probeService;

  StreamSubscription<NativeGuardEvent>? _eventSub;

  NetworkSnapshot _snapshot = NetworkSnapshot.initial();
  GuardSettings _settings = const GuardSettings();
  DnsLeakReport? _latestReport;
  ScanPhase _scanPhase = ScanPhase.idle;
  bool _isScanning = false;
  bool _isBusy = false;
  String? _lastFeedback;
  final List<GuardLogEntry> _logs = [];
  int _logSeq = 0;

  NetworkSnapshot get snapshot => _snapshot;
  GuardSettings get settings => _settings;
  DnsLeakReport? get latestReport => _latestReport;
  ScanPhase get scanPhase => _scanPhase;
  bool get isScanning => _isScanning;
  bool get isBusy => _isBusy;
  String? get lastFeedback => _lastFeedback;
  List<GuardLogEntry> get logs => List.unmodifiable(_logs);

  LeakSeverity get overallSeverity {
    if (_latestReport != null) {
      return _latestReport!.severity;
    }
    if (_snapshot.vpnActive &&
        (_snapshot.privateDnsActive || _snapshot.rootFirewallActive)) {
      return LeakSeverity.safe;
    }
    if (_snapshot.vpnActive || _snapshot.privateDnsActive) {
      return LeakSeverity.warning;
    }
    return LeakSeverity.unknown;
  }

  int get overallScore {
    if (_latestReport != null) return _latestReport!.score;
    var base = 40;
    if (_snapshot.vpnActive) base += 35;
    if (_snapshot.privateDnsActive) base += 20;
    if (_snapshot.rootFirewallActive) base += 15;
    return base.clamp(0, 100);
  }

  Future<void> initialize() async {
    final savedJson = await _bridge.loadSettingsJson();
    _settings = GuardSettings.decodeOrDefault(savedJson);

    _snapshot = await _bridge.getNetworkSnapshot();
    _appendLog(
      type: GuardEventType.protectionEnabled,
      severity: _snapshot.vpnActive ? LeakSeverity.safe : LeakSeverity.warning,
      title: '卫士初始化完成',
      message:
          '平台：${_snapshot.platform.toUpperCase()} · VPN：${_snapshot.vpnActive ? "已连接" : "未连接"} · 加密 DNS：${_snapshot.privateDnsActive ? "已启用" : "未启用"}',
    );

    _eventSub?.cancel();
    _eventSub = _bridge.events.listen(_handleNativeEvent);
    notifyListeners();
  }

  Future<void> refreshSnapshot() async {
    final fresh = await _bridge.getNetworkSnapshot();
    _applySnapshot(fresh, triggerAlerts: false);
  }

  Future<DnsLeakReport> runLeakScan() async {
    if (_isScanning && _latestReport != null) {
      return _latestReport!;
    }
    _isScanning = true;
    _scanPhase = ScanPhase.readingNetwork;
    notifyListeners();

    try {
      final freshSnapshot = await _bridge.getNetworkSnapshot();
      _snapshot = freshSnapshot;
      notifyListeners();

      final report = await _probeService.runFullScan(
        snapshot: _snapshot,
        provider: _settings.activeProvider,
        onPhase: (phase) {
          _scanPhase = phase;
          notifyListeners();
        },
      );

      _latestReport = report;
      _appendLog(
        type: report.severity == LeakSeverity.leaked
            ? GuardEventType.leakDetected
            : GuardEventType.scanCompleted,
        severity: report.severity,
        title: 'DNS 泄漏检测完成（评分 ${report.score}/100）',
        message:
            '结论：${report.severity.labelZh} · 捕获解析器 ${report.detectedResolvers.length} 个 · IPv4：${report.ipv4Egress?.ip ?? "未知"}${report.ipv6Egress != null ? " · IPv6：${report.ipv6Egress!.ip}" : ""}',
      );

      if (report.severity == LeakSeverity.leaked) {
        await _bridge.sendAlertNotification(
          title: '⚠️ 检测到 DNS / IPv6 泄漏',
          body: '安全评分 ${report.score}/100，发现异常出口或解析器，请立即查看修复建议。',
          critical: true,
        );
      }
      return report;
    } finally {
      _isScanning = false;
      notifyListeners();
    }
  }

  Future<void> updateSettings(GuardSettings updated) async {
    _settings = updated;
    await _bridge.saveSettingsJson(updated.encode());
    notifyListeners();
  }

  Future<String> toggleGuardService(bool enable) async {
    _isBusy = true;
    notifyListeners();
    try {
      final ok = enable
          ? await _bridge.startGuardService(_settings)
          : await _bridge.stopGuardService();
      await refreshSnapshot();
      final msg = ok
          ? (enable ? '后台防泄漏监控卫士已启动' : '后台防泄漏监控卫士已停止')
          : '切换后台监控服务失败，请检查系统通知权限';
      _lastFeedback = msg;
      _appendLog(
        type: enable
            ? GuardEventType.protectionEnabled
            : GuardEventType.protectionDisabled,
        severity: ok ? LeakSeverity.safe : LeakSeverity.warning,
        title: enable ? '开启后台防泄漏守护' : '关闭后台防泄漏守护',
        message: msg,
      );
      return msg;
    } finally {
      _isBusy = false;
      notifyListeners();
    }
  }

  Future<NativeActionResult> applyIosEncryptedDns() async {
    _isBusy = true;
    notifyListeners();
    try {
      final result = await _bridge.applyIosEncryptedDns(
        provider: _settings.activeProvider,
        protocol: _settings.protocol,
        onDemandMode: _settings.iosOnDemandMode,
      );
      await refreshSnapshot();
      _lastFeedback = result.message;
      _appendLog(
        type: result.success
            ? GuardEventType.protectionEnabled
            : GuardEventType.error,
        severity: result.success ? LeakSeverity.safe : LeakSeverity.warning,
        title: 'iOS 系统级加密 DNS 配置',
        message: result.message,
      );
      return result;
    } finally {
      _isBusy = false;
      notifyListeners();
    }
  }

  Future<NativeActionResult> removeIosEncryptedDns() async {
    _isBusy = true;
    notifyListeners();
    try {
      final result = await _bridge.removeIosEncryptedDns();
      await refreshSnapshot();
      _lastFeedback = result.message;
      _appendLog(
        type: GuardEventType.protectionDisabled,
        severity: LeakSeverity.warning,
        title: '移除 iOS 加密 DNS 配置',
        message: result.message,
      );
      return result;
    } finally {
      _isBusy = false;
      notifyListeners();
    }
  }

  Future<NativeActionResult> toggleRootFirewall(bool enable) async {
    _isBusy = true;
    notifyListeners();
    try {
      final result = await _bridge.applyRootFirewall(
        enable: enable,
        blockIpv6: _settings.blockIpv6InRootFirewall,
        allowDot: _settings.allowDotInRootFirewall,
      );
      await refreshSnapshot();
      _lastFeedback = result.message;
      _appendLog(
        type: GuardEventType.firewallUpdated,
        severity: result.success
            ? (result.firewallActive ? LeakSeverity.safe : LeakSeverity.warning)
            : LeakSeverity.warning,
        title: enable ? '启用 Root iptables 硬拦截' : '关闭 Root iptables 硬拦截',
        message: result.message,
      );
      return result;
    } finally {
      _isBusy = false;
      notifyListeners();
    }
  }

  Future<bool> openSystemDnsSettings() => _bridge.openSystemDnsSettings();

  Future<bool> openSystemVpnSettings() => _bridge.openSystemVpnSettings();

  void clearLogs() {
    _logs.clear();
    notifyListeners();
  }

  void _handleNativeEvent(NativeGuardEvent event) {
    if (event.eventType == 'guardAlert' && event.alertTitle != null) {
      _appendLog(
        type: GuardEventType.leakDetected,
        severity: LeakSeverity.leaked,
        title: event.alertTitle!,
        message: event.alertBody ?? '',
      );
      notifyListeners();
      return;
    }

    if (event.snapshot != null) {
      _applySnapshot(event.snapshot!, triggerAlerts: true);
    }
  }

  void _applySnapshot(NetworkSnapshot next, {required bool triggerAlerts}) {
    final prev = _snapshot;
    _snapshot = next;

    var networkMeaningfullyChanged = false;

    if (prev.vpnActive != next.vpnActive) {
      networkMeaningfullyChanged = true;
      if (!next.vpnActive && prev.vpnActive) {
        _appendLog(
          type: GuardEventType.vpnDisconnected,
          severity: next.privateDnsActive
              ? LeakSeverity.warning
              : LeakSeverity.leaked,
          title: 'VPN 隧道已断开',
          message: next.privateDnsActive
              ? 'VPN 连接已中断，但系统加密 DNS 仍在保护域名解析。'
              : 'VPN 连接已中断且未启用加密 DNS，存在明文 DNS 泄漏风险！',
        );
        if (triggerAlerts && _settings.alertOnVpnDrop) {
          _bridge.sendAlertNotification(
            title: '⚠️ VPN 连接已中断',
            body: next.privateDnsActive
                ? 'VPN 已断开，系统加密 DNS 仍在生效中。'
                : 'VPN 已断开且未开启加密 DNS，请立即检查网络连接！',
            critical: true,
          );
        }
      } else if (next.vpnActive && !prev.vpnActive) {
        _appendLog(
          type: GuardEventType.vpnConnected,
          severity: LeakSeverity.safe,
          title: 'VPN 隧道已连接',
          message: next.vpnInterfaces.isNotEmpty
              ? '活跃接口：${next.vpnInterfaces.join(", ")}'
              : '检测到 VPN 通道恢复连接。',
        );
      }
    }

    final prevDns = prev.systemDnsServers.join(',');
    final nextDns = next.systemDnsServers.join(',');
    if (prevDns.isNotEmpty && nextDns.isNotEmpty && prevDns != nextDns) {
      networkMeaningfullyChanged = true;
      _appendLog(
        type: GuardEventType.dnsChanged,
        severity: next.privateDnsActive
            ? LeakSeverity.safe
            : LeakSeverity.warning,
        title: '系统 DNS 地址变更',
        message: '由 [$prevDns] 变更为 [$nextDns]',
      );
      if (triggerAlerts && _settings.alertOnDnsChange && !next.privateDnsActive) {
        _bridge.sendAlertNotification(
          title: '系统 DNS 发生变更',
          body: '当前 DNS：$nextDns，建议立即复检是否泄漏。',
          critical: false,
        );
      }
    }

    notifyListeners();

    if (triggerAlerts &&
        networkMeaningfullyChanged &&
        _settings.autoScanOnNetworkChange &&
        !_isScanning) {
      unawaited(runLeakScan());
    }
  }

  void _appendLog({
    required GuardEventType type,
    required LeakSeverity severity,
    required String title,
    required String message,
  }) {
    _logSeq++;
    _logs.insert(
      0,
      GuardLogEntry(
        id: 'log_$_logSeq',
        timestamp: DateTime.now(),
        type: type,
        severity: severity,
        title: title,
        message: message,
      ),
    );
    if (_logs.length > 200) {
      _logs.removeRange(200, _logs.length);
    }
  }

  @override
  void dispose() {
    _eventSub?.cancel();
    super.dispose();
  }
}
