/// Deterministic DNS and IPv6 leak analysis engine.
library;

import '../models/dns_models.dart';

class LeakAnalyzer {
  const LeakAnalyzer();

  /// Evaluates telemetry + probe results to produce a comprehensive [DnsLeakReport].
  DnsLeakReport analyze({
    required NetworkSnapshot snapshot,
    required EgressIpInfo? ipv4Egress,
    required EgressIpInfo? ipv6Egress,
    required List<DnsResolverNode> detectedResolvers,
    required bool dohDirectCheckOk,
    required int? dohLatencyMs,
    String? probeError,
    DateTime? timestamp,
  }) {
    final findings = <LeakFinding>[];
    var score = 100;
    var hasLeak = false;
    var hasWarning = false;

    void addFinding(LeakFinding finding, int penalty) {
      findings.add(finding);
      score -= penalty;
      if (finding.severity == LeakSeverity.leaked) {
        hasLeak = true;
      } else if (finding.severity == LeakSeverity.warning) {
        hasWarning = true;
      }
    }

    // 1. VPN tunnel status check
    if (!snapshot.vpnActive) {
      addFinding(
        LeakFinding(
          id: 'vpn_inactive',
          title: '未检测到活跃的 VPN 隧道',
          detail: '当前设备未通过 VPN 虚拟网卡路由流量，普通 DNS 与出口流量将直接暴露给当前网络/运营商。',
          severity: snapshot.privateDnsActive
              ? LeakSeverity.warning
              : LeakSeverity.leaked,
          recommendation: snapshot.isAndroid
              ? '请先连接你的 VPN，并在系统「VPN 设置」中开启「始终开启的 VPN」和「阻断未通过 VPN 的连接」。'
              : '请先连接你的 VPN，并在「防护配置」中启用系统级加密 DNS，以防止 VPN 断开时的明文 DNS 泄漏。',
        ),
        snapshot.privateDnsActive ? 25 : 40,
      );
    } else {
      findings.add(
        LeakFinding(
          id: 'vpn_active',
          title: 'VPN 隧道已连接',
          detail: snapshot.vpnInterfaces.isNotEmpty
              ? '检测到活跃 VPN 接口：${snapshot.vpnInterfaces.join(', ')}。'
              : '检测到系统 VPN 传输通道处于活跃状态。',
          severity: LeakSeverity.safe,
          recommendation: '保持后台防泄漏监控开启，以便在 VPN 意外中断时第一时间收到告警。',
        ),
      );
    }

    // 2. Encrypted DNS / Private DNS check
    if (snapshot.privateDnsActive) {
      findings.add(
        LeakFinding(
          id: 'encrypted_dns_active',
          title: snapshot.isIos ? '系统级加密 DNS 已启用' : 'Android 私人 DNS 已启用',
          detail: snapshot.privateDnsServerName != null
              ? '当前加密解析服务：${snapshot.privateDnsServerName}。即使发生路由抖动，明文 DNS 查询也不会暴露给本地运营商。'
              : '系统级加密 DNS 通道已生效，有效阻断明文 UDP/53 劫持与窃听。',
          severity: LeakSeverity.safe,
          recommendation: '无需额外操作，建议定期复检确保配置持续生效。',
        ),
      );
    } else if (!snapshot.rootFirewallActive) {
      addFinding(
        LeakFinding(
          id: 'encrypted_dns_inactive',
          title: snapshot.isIos
              ? '尚未启用系统级加密 DNS (DoH/DoT)'
              : 'Android 私人 DNS (DoT) 未开启',
          detail: '设备当前未启用操作系统层面的加密 DNS。一旦 VPN 断线、重连或出现分流规则疏漏，DNS 请求会立即回退至明文运营商 DNS。',
          severity: LeakSeverity.warning,
          recommendation: snapshot.isIos
              ? '前往「防护配置」一键写入 DoH/DoT 配置，并在「设置 → 通用 → VPN 与设备管理 → DNS」中勾选本应用。'
              : '前往「防护配置」复制 DoT 主机名，并点击打开系统「私人 DNS」设置填入。',
        ),
        18,
      );
    }

    // 3. Local router / RFC1918 system DNS server check while VPN is active
    final localDnsServers = snapshot.systemDnsServers.where(_isLocalOrLanIp).toList();
    if (snapshot.vpnActive &&
        localDnsServers.isNotEmpty &&
        !snapshot.privateDnsActive &&
        !snapshot.rootFirewallActive) {
      addFinding(
        LeakFinding(
          id: 'local_lan_dns_exposed',
          title: '系统 DNS 仍指向局域网/路由器地址',
          detail:
              'VPN 已连接，但系统 DNS 列表包含局域网地址（${localDnsServers.join(', ')}）且未启用加密 DNS，存在经由本地路由器向外泄漏 DNS 的高风险。',
          severity: LeakSeverity.warning,
          recommendation: '启用系统级加密 DNS（DoH/DoT），或检查 VPN 客户端设置中的「阻止局域网 DNS / 强制隧道 DNS」选项。',
        ),
        15,
      );
    }

    // 4. Detected recursive DNS resolvers vs. VPN egress correlation
    if (detectedResolvers.isNotEmpty && ipv4Egress != null) {
      final suspiciousResolvers = <DnsResolverNode>[];
      final encryptedResolvers = <DnsResolverNode>[];
      final matchedVpnResolvers = <DnsResolverNode>[];

      for (final resolver in detectedResolvers) {
        if (resolver.isKnownEncryptedProvider) {
          encryptedResolvers.add(resolver);
          continue;
        }
        final sameCountry = ipv4Egress.normalizedCountryCode.isNotEmpty &&
            resolver.normalizedCountryCode == ipv4Egress.normalizedCountryCode;
        final sameAsn = ipv4Egress.normalizedAsn.isNotEmpty &&
            resolver.normalizedAsn == ipv4Egress.normalizedAsn;

        if (sameAsn || sameCountry) {
          matchedVpnResolvers.add(resolver);
        } else {
          suspiciousResolvers.add(resolver);
        }
      }

      if (suspiciousResolvers.isNotEmpty) {
        final summary = suspiciousResolvers
            .map((r) =>
                '${r.ip} (${r.country ?? r.countryCode ?? '未知地区'} · ${r.isp ?? r.asn ?? '未知运营商'})')
            .join('；');
        addFinding(
          LeakFinding(
            id: 'dns_resolver_mismatch',
            title: '发现异常 DNS 出口（疑似 DNS 泄漏）',
            detail:
                '当前出口 IP 位于 ${ipv4Egress.country ?? ipv4Egress.countryCode ?? '未知地区'} (${ipv4Egress.displayOrg})，但检测到非加密 DNS 解析器来自其他地区/运营商：$summary。',
            severity: LeakSeverity.leaked,
            recommendation: snapshot.isIos
                ? '立即启用本应用的系统级 DoH/DoT 配置，并断开重连 VPN 刷新系统 DNS 缓存。'
                : '立即开启 Android 私人 DNS（指定 DoT 主机名）并在 VPN 设置中开启「无 VPN 时阻断连接」；已 Root 设备可开启本应用的 iptables DNS 硬拦截。',
          ),
          45,
        );
      } else if (detectedResolvers.length > 1 &&
          matchedVpnResolvers.isNotEmpty &&
          encryptedResolvers.isNotEmpty) {
        addFinding(
          LeakFinding(
            id: 'mixed_dns_resolvers',
            title: '检测到混合 DNS 解析路径',
            detail:
                '同时观测到 VPN 所在地区 DNS 与第三方加密 DNS 解析器（共 ${detectedResolvers.length} 个），说明系统存在并发/分流解析。',
            severity: LeakSeverity.warning,
            recommendation: '若这是你主动配置的加密 DNS，则风险较低；否则建议统一收口到单一零日志 DoH/DoT 服务。',
          ),
          10,
        );
      } else {
        findings.add(
          LeakFinding(
            id: 'dns_resolvers_clean',
            title: 'DNS 解析出口一致且受保护',
            detail: encryptedResolvers.isNotEmpty
                ? '观测到的 ${detectedResolvers.length} 个解析节点均属于受信任加密 DNS 提供商。'
                : '观测到的 ${detectedResolvers.length} 个解析节点均与当前 VPN 出口归属地一致。',
            severity: LeakSeverity.safe,
            recommendation: '当前 DNS 出口表现正常。',
          ),
        );
      }
    } else if (probeError != null) {
      addFinding(
        LeakFinding(
          id: 'probe_incomplete',
          title: '部分远程探测未完成',
          detail: '网络探测阶段遇到异常：$probeError。仍已基于本地网络接口状态给出评估。',
          severity: LeakSeverity.warning,
          recommendation: '请确认当前网络连接正常后重试检测。',
        ),
        10,
      );
    }

    // 5. Dual-stack IPv6 leak detection
    if (snapshot.vpnActive && ipv6Egress != null && ipv4Egress != null) {
      final ipv6CountryMismatch = ipv4Egress.normalizedCountryCode.isNotEmpty &&
          ipv6Egress.normalizedCountryCode.isNotEmpty &&
          ipv6Egress.normalizedCountryCode != ipv4Egress.normalizedCountryCode;
      final ipv6AsnMismatch = ipv4Egress.normalizedAsn.isNotEmpty &&
          ipv6Egress.normalizedAsn.isNotEmpty &&
          ipv6Egress.normalizedAsn != ipv4Egress.normalizedAsn;

      if (ipv6CountryMismatch || ipv6AsnMismatch) {
        addFinding(
          LeakFinding(
            id: 'ipv6_leak_detected',
            title: '检测到 IPv6 旁路泄漏',
            detail:
                'IPv4 流量经由 ${ipv4Egress.country ?? ipv4Egress.ip} (${ipv4Egress.displayOrg})，但 IPv6 公网出口 ${ipv6Egress.ip} 暴露在 ${ipv6Egress.country ?? '另一网络'} (${ipv6Egress.displayOrg})，可能绕过 VPN 隧道并触发 IPv6 DNS (AAAA) 泄漏。',
            severity: LeakSeverity.leaked,
            recommendation: snapshot.rootAvailable
                ? '在「防护配置」中启用 Root 防火墙并勾选「阻断非 VPN 的 IPv6 流量」，或在 VPN 客户端中开启 IPv6 隧道/禁用 IPv6。'
                : '请在你的 VPN 客户端中开启 IPv6 路由保护或关闭手机当前 Wi-Fi/蜂窝网络的 IPv6 暴露。',
          ),
          35,
        );
      } else {
        findings.add(
          LeakFinding(
            id: 'ipv6_consistent',
            title: 'IPv6 出口与 VPN 一致',
            detail: '检测到公网 IPv6 (${ipv6Egress.ip})，且其归属网络与 IPv4 VPN 出口一致。',
            severity: LeakSeverity.safe,
            recommendation: 'IPv6 隧道配置正常。',
          ),
        );
      }
    } else if (ipv6Egress == null) {
      findings.add(
        LeakFinding(
          id: 'ipv6_not_exposed',
          title: '未检测到公网 IPv6 泄漏',
          detail: '公网 IPv6 探测不可达或已被 VPN 屏蔽，不存在 IPv6 旁路泄漏。',
          severity: LeakSeverity.safe,
          recommendation: '无需额外处理。',
        ),
      );
    }

    // 6. Direct DoH channel verification
    if (!dohDirectCheckOk) {
      addFinding(
        LeakFinding(
          id: 'doh_unreachable',
          title: '当前加密 DNS (DoH) 节点探测超时',
          detail: '直连测试所选 DoH 解析端点失败，可能导致加密 DNS 回退或解析变慢。',
          severity: LeakSeverity.warning,
          recommendation: '在「防护配置」中切换其他低延迟 DoH/DoT 提供商（如 Cloudflare / Quad9 / Mullvad）后重新测试。',
        ),
        10,
      );
    }

    // Bonus resilience check: Root firewall active on Android
    if (snapshot.rootFirewallActive) {
      findings.add(
        LeakFinding(
          id: 'root_firewall_active',
          title: 'Root iptables DNS 硬拦截已生效',
          detail: '所有非 VPN 虚拟网卡的 UDP/TCP 53 明文 DNS 流量已被内核防火墙直接丢弃。',
          severity: LeakSeverity.safe,
          recommendation: '内核级防泄漏保护正在运行。',
        ),
      );
    }

    score = score.clamp(0, 100);

    final severity = hasLeak
        ? LeakSeverity.leaked
        : (hasWarning ? LeakSeverity.warning : LeakSeverity.safe);

    return DnsLeakReport(
      timestamp: timestamp ?? DateTime.now(),
      severity: severity,
      score: score,
      networkSnapshot: snapshot,
      ipv4Egress: ipv4Egress,
      ipv6Egress: ipv6Egress,
      detectedResolvers: detectedResolvers,
      dohDirectCheckOk: dohDirectCheckOk,
      dohLatencyMs: dohLatencyMs,
      findings: findings,
      probeError: probeError,
    );
  }

  /// Checks whether an IP address belongs to private LAN / link-local ranges.
  static bool isLocalOrLanIp(String ip) => _isLocalOrLanIp(ip);

  static bool _isLocalOrLanIp(String rawIp) {
    final ip = rawIp.trim().toLowerCase().split('%').first;
    if (ip.isEmpty) return false;
    // IPv4 RFC1918 & link-local & loopback
    if (ip.startsWith('10.') ||
        ip.startsWith('192.168.') ||
        ip.startsWith('127.') ||
        ip.startsWith('169.254.')) {
      return true;
    }
    if (ip.startsWith('172.')) {
      final parts = ip.split('.');
      if (parts.length == 4) {
        final second = int.tryParse(parts[1]);
        if (second != null && second >= 16 && second <= 31) return true;
      }
    }
    // IPv6 link-local / ULA / loopback
    if (ip == '::1' ||
        ip.startsWith('fe80:') ||
        ip.startsWith('fc') ||
        ip.startsWith('fd')) {
      return true;
    }
    return false;
  }
}
