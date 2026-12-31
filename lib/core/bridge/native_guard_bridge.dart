/// Platform channel bridge to native iOS (Swift / NetworkExtension) and
/// Android (Kotlin / ConnectivityManager / ForegroundService / Root iptables).
library;

import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';

import '../models/dns_models.dart';
import '../models/guard_models.dart';

class NativeActionResult {
  const NativeActionResult({
    required this.success,
    required this.message,
    this.isEnabledInSystem = false,
    this.firewallActive = false,
  });

  final bool success;
  final String message;
  final bool isEnabledInSystem;
  final bool firewallActive;
}

class NativeGuardEvent {
  const NativeGuardEvent({
    required this.eventType,
    this.snapshot,
    this.alertTitle,
    this.alertBody,
  });

  final String eventType; // 'networkSnapshot' | 'guardAlert'
  final NetworkSnapshot? snapshot;
  final String? alertTitle;
  final String? alertBody;
}

abstract class GuardBridge {
  Future<NetworkSnapshot> getNetworkSnapshot();
  Future<bool> startGuardService(GuardSettings settings);
  Future<bool> stopGuardService();
  Future<NativeActionResult> applyIosEncryptedDns({
    required DnsProviderPreset provider,
    required EncryptedDnsProtocol protocol,
    required IosOnDemandMode onDemandMode,
  });
  Future<NativeActionResult> removeIosEncryptedDns();
  Future<bool> openSystemDnsSettings();
  Future<bool> openSystemVpnSettings();
  Future<bool> checkRootAccess();
  Future<NativeActionResult> applyRootFirewall({
    required bool enable,
    required bool blockIpv6,
    required bool allowDot,
  });
  Future<bool> sendAlertNotification({
    required String title,
    required String body,
    bool critical = true,
  });
  Future<String?> loadSettingsJson();
  Future<bool> saveSettingsJson(String json);
  Stream<NativeGuardEvent> get events;
}

class NativeGuardBridge implements GuardBridge {
  NativeGuardBridge();

  static const MethodChannel _controlChannel =
      MethodChannel('com.vpndnsguard/control');
  static const EventChannel _eventsChannel =
      EventChannel('com.vpndnsguard/events');

  Stream<NativeGuardEvent>? _cachedStream;

  String get _fallbackPlatform {
    if (Platform.isIOS) return 'ios';
    if (Platform.isAndroid) return 'android';
    return 'other';
  }

  @override
  Future<NetworkSnapshot> getNetworkSnapshot() async {
    try {
      final result = await _controlChannel.invokeMethod<dynamic>(
        'getNetworkSnapshot',
      );
      if (result is Map) {
        return NetworkSnapshot.fromMap(result);
      }
    } on MissingPluginException {
      // Running in widget test or unsupported desktop host.
    } on PlatformException {
      // Return safe fallback snapshot.
    }
    return NetworkSnapshot.initial(platform: _fallbackPlatform);
  }

  @override
  Future<bool> startGuardService(GuardSettings settings) async {
    try {
      final result = await _controlChannel.invokeMethod<bool>(
        'startGuardService',
        settings.toJson(),
      );
      return result == true;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  @override
  Future<bool> stopGuardService() async {
    try {
      final result = await _controlChannel.invokeMethod<bool>(
        'stopGuardService',
      );
      return result == true;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  @override
  Future<NativeActionResult> applyIosEncryptedDns({
    required DnsProviderPreset provider,
    required EncryptedDnsProtocol protocol,
    required IosOnDemandMode onDemandMode,
  }) async {
    try {
      final result = await _controlChannel.invokeMethod<dynamic>(
        'applyIosEncryptedDns',
        {
          'protocol': protocol.name,
          'dohUrl': provider.dohUrl,
          'dotHostname': provider.dotHostname,
          'bootstrapIps': provider.bootstrapIps,
          'onDemandMode': onDemandMode.name,
        },
      );
      if (result is Map) {
        return NativeActionResult(
          success: result['success'] == true,
          isEnabledInSystem: result['isEnabledInSystem'] == true,
          message: result['message']?.toString() ?? '已更新 iOS 系统加密 DNS 配置',
        );
      }
    } on PlatformException catch (e) {
      return NativeActionResult(
        success: false,
        message: e.message ?? '写入 iOS NEDNSSettingsManager 配置失败',
      );
    } on MissingPluginException {
      return const NativeActionResult(
        success: false,
        message: '当前平台不支持 iOS NEDNSSettingsManager',
      );
    }
    return const NativeActionResult(success: false, message: '未知响应');
  }

  @override
  Future<NativeActionResult> removeIosEncryptedDns() async {
    try {
      final result = await _controlChannel.invokeMethod<dynamic>(
        'removeIosEncryptedDns',
      );
      if (result is Map) {
        return NativeActionResult(
          success: result['success'] == true,
          message: result['message']?.toString() ?? '已移除系统加密 DNS 配置',
        );
      }
    } on PlatformException catch (e) {
      return NativeActionResult(
        success: false,
        message: e.message ?? '移除 iOS 加密 DNS 配置失败',
      );
    } on MissingPluginException {
      return const NativeActionResult(
        success: false,
        message: '当前平台不支持 iOS NEDNSSettingsManager',
      );
    }
    return const NativeActionResult(success: false, message: '未知响应');
  }

  @override
  Future<bool> openSystemDnsSettings() async {
    try {
      final result = await _controlChannel.invokeMethod<bool>(
        'openSystemDnsSettings',
      );
      return result == true;
    } catch (_) {
      return false;
    }
  }

  @override
  Future<bool> openSystemVpnSettings() async {
    try {
      final result = await _controlChannel.invokeMethod<bool>(
        'openSystemVpnSettings',
      );
      return result == true;
    } catch (_) {
      return false;
    }
  }

  @override
  Future<bool> checkRootAccess() async {
    try {
      final result = await _controlChannel.invokeMethod<bool>(
        'checkRootAccess',
      );
      return result == true;
    } catch (_) {
      return false;
    }
  }

  @override
  Future<NativeActionResult> applyRootFirewall({
    required bool enable,
    required bool blockIpv6,
    required bool allowDot,
  }) async {
    try {
      final result = await _controlChannel.invokeMethod<dynamic>(
        'applyRootFirewall',
        {
          'enable': enable,
          'blockIpv6': blockIpv6,
          'allowDot': allowDot,
        },
      );
      if (result is Map) {
        return NativeActionResult(
          success: result['success'] == true,
          firewallActive: result['active'] == true,
          message: result['message']?.toString() ?? '',
        );
      }
    } on PlatformException catch (e) {
      return NativeActionResult(
        success: false,
        message: e.message ?? '执行 Root iptables 防火墙失败',
      );
    } on MissingPluginException {
      return const NativeActionResult(
        success: false,
        message: '当前平台不支持 Android Root 防火墙',
      );
    }
    return const NativeActionResult(success: false, message: '未知响应');
  }

  @override
  Future<bool> sendAlertNotification({
    required String title,
    required String body,
    bool critical = true,
  }) async {
    try {
      final result = await _controlChannel.invokeMethod<bool>(
        'sendAlertNotification',
        {
          'title': title,
          'body': body,
          'critical': critical,
        },
      );
      return result == true;
    } catch (_) {
      return false;
    }
  }

  @override
  Future<String?> loadSettingsJson() async {
    try {
      return await _controlChannel.invokeMethod<String>('loadSettingsJson');
    } catch (_) {
      return null;
    }
  }

  @override
  Future<bool> saveSettingsJson(String json) async {
    try {
      final result = await _controlChannel.invokeMethod<bool>(
        'saveSettingsJson',
        {'json': json},
      );
      return result == true;
    } catch (_) {
      return false;
    }
  }

  @override
  Stream<NativeGuardEvent> get events {
    _cachedStream ??= _eventsChannel
        .receiveBroadcastStream()
        .map<NativeGuardEvent?>((dynamic event) {
          if (event is! Map) return null;
          final type = event['eventType']?.toString() ?? 'networkSnapshot';
          if (type == 'guardAlert') {
            return NativeGuardEvent(
              eventType: type,
              alertTitle: event['title']?.toString(),
              alertBody: event['body']?.toString(),
            );
          }
          return NativeGuardEvent(
            eventType: 'networkSnapshot',
            snapshot: NetworkSnapshot.fromMap(event),
          );
        })
        .where((e) => e != null)
        .cast<NativeGuardEvent>()
        .handleError((_) {});
    return _cachedStream!;
  }
}
