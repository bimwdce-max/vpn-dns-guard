/// Dashboard screen showing real-time VPN/DNS protection status, security score,
/// live telemetry cards, and platform-tailored hardening quick actions.
library;

import 'package:material_ui/material_ui.dart';

import '../../core/models/dns_models.dart';
import '../../core/state/guard_controller.dart';
import '../theme/app_theme.dart';
import '../widgets/guard_widgets.dart';

class DashboardTab extends StatelessWidget {
  const DashboardTab({
    super.key,
    required this.controller,
    required this.onNavigateTab,
    required this.onShowMessage,
  });

  final GuardController controller;
  final void Function(int tabIndex) onNavigateTab;
  final void Function(String message) onShowMessage;

  @override
  Widget build(BuildContext context) {
    final snapshot = controller.snapshot;
    final report = controller.latestReport;
    final severity = controller.overallSeverity;
    final score = controller.overallScore;
    final accentColor = AppColors.forSeverity(severity);

    return RefreshIndicator(
      onRefresh: controller.refreshSnapshot,
      child: ListView(
        padding: const EdgeInsets.fromLTRB(16, 12, 16, 28),
        children: [
          // Hero protection card
          Container(
            padding: const EdgeInsets.all(20),
            decoration: BoxDecoration(
              gradient: LinearGradient(
                begin: Alignment.topLeft,
                end: Alignment.bottomRight,
                colors: [
                  accentColor.withValues(alpha: 0.18),
                  AppColors.surface,
                ],
              ),
              borderRadius: BorderRadius.circular(20),
              border: Border.all(
                color: accentColor.withValues(alpha: 0.45),
                width: 1.2,
              ),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          SeverityPill(severity: severity),
                          const SizedBox(height: 12),
                          Text(
                            _headlineFor(snapshot, severity),
                            style: const TextStyle(
                              fontSize: 20,
                              fontWeight: FontWeight.w800,
                              color: AppColors.textPrimary,
                            ),
                          ),
                          const SizedBox(height: 6),
                          Text(
                            report != null
                                ? '最近检测：${_formatTime(report.timestamp)} · 捕获 ${report.detectedResolvers.length} 个 DNS 节点'
                                : '点击下方按钮运行多子域 DNS + IPv6 实时泄漏探测',
                            style: const TextStyle(
                              fontSize: 12.5,
                              color: AppColors.textSecondary,
                              height: 1.4,
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 14),
                    SecurityScoreRing(
                      score: score,
                      severity: severity,
                      size: 88,
                    ),
                  ],
                ),
                const SizedBox(height: 18),
                SizedBox(
                  width: double.infinity,
                  child: FilledButton.icon(
                    onPressed: controller.isScanning
                        ? null
                        : () async {
                            onNavigateTab(1);
                            await controller.runLeakScan();
                          },
                    style: FilledButton.styleFrom(
                      backgroundColor: AppColors.accent,
                      foregroundColor: AppColors.bg,
                      padding: const EdgeInsets.symmetric(vertical: 14),
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(14),
                      ),
                    ),
                    icon: controller.isScanning
                        ? const SizedBox(
                            width: 18,
                            height: 18,
                            child: CircularProgressIndicator(
                              strokeWidth: 2,
                              color: AppColors.bg,
                            ),
                          )
                        : const Icon(Icons.radar_rounded),
                    label: Text(
                      controller.isScanning
                          ? controller.scanPhase.labelZh
                          : '立即检测 DNS / IPv6 泄漏',
                      style: const TextStyle(
                        fontSize: 15,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ),

          const SizedBox(height: 20),
          const SectionHeader(title: '实时网络遥测'),

          GridView.count(
            crossAxisCount: 2,
            shrinkWrap: true,
            physics: const NeverScrollableScrollPhysics(),
            mainAxisSpacing: 12,
            crossAxisSpacing: 12,
            childAspectRatio: 1.38,
            children: [
              _TelemetryCard(
                icon: Icons.vpn_lock_rounded,
                title: 'VPN 隧道',
                value: snapshot.vpnActive ? '已连接' : '未检测到',
                subtitle: snapshot.vpnInterfaces.isNotEmpty
                    ? snapshot.vpnInterfaces.join(', ')
                    : (snapshot.transportTypes.isNotEmpty
                        ? '通道: ${snapshot.transportTypes.join("/")}'
                        : '等待连接 VPN'),
                color: snapshot.vpnActive ? AppColors.safe : AppColors.leaked,
              ),
              _TelemetryCard(
                icon: Icons.enhanced_encryption_rounded,
                title: snapshot.isIos ? '系统加密 DNS' : 'Android 私人 DNS',
                value: snapshot.privateDnsActive ? '已启用' : '未启用',
                subtitle: snapshot.privateDnsServerName ??
                    (snapshot.isIos ? 'NEDNSSettings' : '系统 DoT'),
                color: snapshot.privateDnsActive
                    ? AppColors.safe
                    : AppColors.warning,
              ),
              _TelemetryCard(
                icon: Icons.dns_rounded,
                title: '系统 DNS',
                value: snapshot.systemDnsServers.isEmpty
                    ? '系统托管'
                    : '${snapshot.systemDnsServers.length} 个服务器',
                subtitle: snapshot.systemDnsServers.isEmpty
                    ? '未暴露明文列表'
                    : snapshot.systemDnsServers.take(2).join(', '),
                color: AppColors.accent,
              ),
              _TelemetryCard(
                icon: Icons.public_rounded,
                title: 'IPv6 状态',
                value: snapshot.hasIpv6 ? '检测到 IPv6' : '无公网 IPv6',
                subtitle: snapshot.rootFirewallActive
                    ? 'Root 防火墙保护中'
                    : (snapshot.hasIpv6 ? '建议复检 IPv6 泄漏' : '旁路风险较低'),
                color: snapshot.hasIpv6 && !snapshot.rootFirewallActive
                    ? AppColors.warning
                    : AppColors.safe,
              ),
            ],
          ),

          const SizedBox(height: 20),
          const SectionHeader(title: '快捷防泄漏操作'),

          Card(
            child: Column(
              children: [
                SwitchListTile(
                  secondary: Icon(
                    Icons.notifications_active_rounded,
                    color: snapshot.foregroundGuardRunning
                        ? AppColors.safe
                        : AppColors.textSecondary,
                  ),
                  title: const Text(
                    '后台断线与 DNS 变更守护',
                    style: TextStyle(fontWeight: FontWeight.w600),
                  ),
                  subtitle: Text(
                    snapshot.isAndroid
                        ? '常驻状态栏监听 VPN 断线与私人 DNS 状态，异常立即告警'
                        : '实时监听网络路径切换与 VPN 接口中断，及时弹出提醒',
                    style: const TextStyle(
                      fontSize: 12.5,
                      color: AppColors.textSecondary,
                    ),
                  ),
                  value: snapshot.foregroundGuardRunning,
                  onChanged: controller.isBusy
                      ? null
                      : (val) async {
                          final msg = await controller.toggleGuardService(val);
                          onShowMessage(msg);
                        },
                ),
                const Divider(height: 1),
                ListTile(
                  leading: const Icon(
                    Icons.shield_rounded,
                    color: AppColors.accent,
                  ),
                  title: Text(
                    snapshot.isIos
                        ? '一键配置 iOS 系统级 DoH / DoT'
                        : '配置 Android 私人 DNS 与无 VPN 阻断',
                    style: const TextStyle(fontWeight: FontWeight.w600),
                  ),
                  subtitle: Text(
                    '当前首选：${controller.settings.activeProvider.name} (${controller.settings.activeProvider.dotHostname})',
                    style: const TextStyle(
                      fontSize: 12.5,
                      color: AppColors.textSecondary,
                    ),
                  ),
                  trailing: const Icon(Icons.chevron_right_rounded),
                  onTap: () => onNavigateTab(2),
                ),
                if (snapshot.rootAvailable) ...[
                  const Divider(height: 1),
                  SwitchListTile(
                    secondary: Icon(
                      Icons.security_rounded,
                      color: snapshot.rootFirewallActive
                          ? AppColors.safe
                          : AppColors.warning,
                    ),
                    title: const Text(
                      'Root iptables DNS 硬拦截',
                      style: TextStyle(fontWeight: FontWeight.w600),
                    ),
                    subtitle: const Text(
                      '内核级拦截非 tun/wg 网卡的 UDP/TCP 53 明文 DNS',
                      style: TextStyle(
                        fontSize: 12.5,
                        color: AppColors.textSecondary,
                      ),
                    ),
                    value: snapshot.rootFirewallActive,
                    onChanged: controller.isBusy
                        ? null
                        : (val) async {
                            final res =
                                await controller.toggleRootFirewall(val);
                            onShowMessage(res.message);
                          },
                  ),
                ],
              ],
            ),
          ),
        ],
      ),
    );
  }

  String _headlineFor(NetworkSnapshot snapshot, LeakSeverity severity) {
    if (severity == LeakSeverity.leaked) {
      return '发现潜在 DNS / IPv6 泄漏';
    }
    if (snapshot.vpnActive &&
        (snapshot.privateDnsActive || snapshot.rootFirewallActive)) {
      return 'VPN 与加密 DNS 双重保护中';
    }
    if (snapshot.vpnActive) {
      return 'VPN 已连接，建议加固加密 DNS';
    }
    if (snapshot.privateDnsActive) {
      return '系统加密 DNS 生效中（VPN 未连）';
    }
    return '尚未开启 VPN 与加密 DNS 防护';
  }

  String _formatTime(DateTime time) {
    final hh = time.hour.toString().padLeft(2, '0');
    final mm = time.minute.toString().padLeft(2, '0');
    final ss = time.second.toString().padLeft(2, '0');
    return '$hh:$mm:$ss';
  }
}

class _TelemetryCard extends StatelessWidget {
  const _TelemetryCard({
    required this.icon,
    required this.title,
    required this.value,
    required this.subtitle,
    required this.color,
  });

  final IconData icon;
  final String title;
  final String value;
  final String subtitle;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(icon, size: 18, color: color),
                const SizedBox(width: 6),
                Expanded(
                  child: Text(
                    title,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 12,
                      color: AppColors.textSecondary,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
              ],
            ),
            const Spacer(),
            Text(
              value,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 16,
                fontWeight: FontWeight.w800,
                color: color,
              ),
            ),
            const SizedBox(height: 4),
            Text(
              subtitle,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(
                fontSize: 11.5,
                color: AppColors.textSecondary,
              ),
            ),
          ],
        ),
      ),
    );
  }
}
