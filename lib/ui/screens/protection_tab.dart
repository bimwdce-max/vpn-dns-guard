/// Protection configuration screen covering encrypted DNS providers,
/// iOS NEDNSSettingsManager (DoH/DoT), Android Private DNS + VPN Kill-Switch
/// guidance, optional Android Root iptables firewall, and alert rules.
library;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import '../../core/models/dns_models.dart';
import '../../core/state/guard_controller.dart';
import '../theme/app_theme.dart';
import '../widgets/guard_widgets.dart';

class ProtectionTab extends StatelessWidget {
  const ProtectionTab({
    super.key,
    required this.controller,
    required this.onShowMessage,
  });

  final GuardController controller;
  final void Function(String message) onShowMessage;

  @override
  Widget build(BuildContext context) {
    final settings = controller.settings;
    final snapshot = controller.snapshot;
    final activeProvider = settings.activeProvider;

    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 12, 16, 32),
      children: [
        const SectionHeader(title: '1. 选择受信任的加密 DNS 服务'),
        Card(
          child: Column(
            children: [
              for (var i = 0; i < DnsProviderPreset.builtIn.length; i++) ...[
                if (i > 0) const Divider(height: 1),
                _buildProviderTile(
                  context,
                  preset: DnsProviderPreset.builtIn[i],
                  selected: settings.selectedProviderId ==
                      DnsProviderPreset.builtIn[i].id,
                ),
              ],
              const Divider(height: 1),
              ListTile(
                leading: Icon(
                  settings.isCustomProvider
                      ? Icons.radio_button_checked_rounded
                      : Icons.radio_button_unchecked_rounded,
                  color: settings.isCustomProvider
                      ? AppColors.accent
                      : AppColors.textSecondary,
                ),
                title: const Text(
                  '自定义 DoH / DoT 服务器',
                  style: TextStyle(fontWeight: FontWeight.w600),
                ),
                subtitle: Text(
                  settings.isCustomProvider
                      ? '${settings.customDohUrl} · ${settings.customDotHost}'
                      : '配置自建 AdGuard Home / NextDNS / ControlD 端点',
                  style: const TextStyle(
                    fontSize: 12,
                    color: AppColors.textSecondary,
                  ),
                ),
                trailing: TextButton(
                  onPressed: () => _showCustomDnsDialog(context),
                  child: const Text('配置'),
                ),
                onTap: () => _showCustomDnsDialog(context),
              ),
            ],
          ),
        ),

        const SizedBox(height: 20),

        // iOS Section (shown primarily on iOS, or when platform == other for preview)
        if (snapshot.isIos || !snapshot.isAndroid) ...[
          const SectionHeader(title: '2. iOS 系统级加密 DNS（与现有 VPN 共存）'),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      const Icon(Icons.apple_rounded, color: AppColors.accent),
                      const SizedBox(width: 8),
                      const Expanded(
                        child: Text(
                          'NEDNSSettingsManager (iOS 14+)',
                          style: TextStyle(
                            fontSize: 15,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                      ),
                      SeverityPill(
                        severity: snapshot.privateDnsActive
                            ? LeakSeverity.safe
                            : LeakSeverity.warning,
                        customLabel:
                            snapshot.privateDnsActive ? '系统已生效' : '未启用',
                      ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  const Text(
                    '注册系统级 DoH / DoT 配置，可在不占用 VPN 槽位的前提下与第三方 VPN 同时运行，防止 VPN 断线或分流时泄露明文 DNS 给运营商。',
                    style: TextStyle(
                      fontSize: 12.5,
                      color: AppColors.textSecondary,
                      height: 1.45,
                    ),
                  ),
                  const SizedBox(height: 14),
                  SegmentedButton<EncryptedDnsProtocol>(
                    segments: const [
                      ButtonSegment(
                        value: EncryptedDnsProtocol.doh,
                        label: Text('DoH (HTTPS)'),
                      ),
                      ButtonSegment(
                        value: EncryptedDnsProtocol.dot,
                        label: Text('DoT (TLS)'),
                      ),
                    ],
                    selected: {settings.protocol},
                    onSelectionChanged: (selection) {
                      controller.updateSettings(
                        settings.copyWith(protocol: selection.first),
                      );
                    },
                  ),
                  const SizedBox(height: 12),
                  DropdownButtonFormField<IosOnDemandMode>(
                    initialValue: settings.iosOnDemandMode,
                    decoration: const InputDecoration(
                      labelText: '按需启用规则 (NEOnDemandRule)',
                      border: OutlineInputBorder(),
                      isDense: true,
                    ),
                    items: IosOnDemandMode.values
                        .map(
                          (mode) => DropdownMenuItem(
                            value: mode,
                            child: Text(mode.labelZh),
                          ),
                        )
                        .toList(),
                    onChanged: (mode) {
                      if (mode != null) {
                        controller.updateSettings(
                          settings.copyWith(iosOnDemandMode: mode),
                        );
                      }
                    },
                  ),
                  const SizedBox(height: 14),
                  Row(
                    children: [
                      Expanded(
                        child: FilledButton.icon(
                          onPressed: controller.isBusy
                              ? null
                              : () async {
                                  final res =
                                      await controller.applyIosEncryptedDns();
                                  onShowMessage(res.message);
                                },
                          icon: const Icon(Icons.lock_rounded),
                          label: const Text('写入系统加密 DNS'),
                        ),
                      ),
                      const SizedBox(width: 10),
                      OutlinedButton(
                        onPressed: controller.isBusy
                            ? null
                            : () async {
                                final res =
                                    await controller.removeIosEncryptedDns();
                                onShowMessage(res.message);
                              },
                        child: const Text('移除'),
                      ),
                    ],
                  ),
                  const SizedBox(height: 12),
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: AppColors.surfaceElevated,
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: const Text(
                      '首次启用步骤：\n1. 点击上方「写入系统加密 DNS」\n2. 打开 iPhone「设置 → 通用 → VPN 与设备管理 → DNS」\n3. 勾选「VPN DNS Guard」即可立即生效',
                      style: TextStyle(
                        fontSize: 12,
                        color: AppColors.textSecondary,
                        height: 1.5,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 20),
        ],

        // Android Section
        if (snapshot.isAndroid || !snapshot.isIos) ...[
          const SectionHeader(title: '2. Android 无 Root 伴随式防泄漏加固'),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      const Icon(Icons.android_rounded, color: AppColors.safe),
                      const SizedBox(width: 8),
                      const Expanded(
                        child: Text(
                          '系统私人 DNS (DoT) + 阻断无 VPN 连接',
                          style: TextStyle(
                            fontSize: 15,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  const Text(
                    'Android 仅允许一个活跃 VPN，因此伴随式防泄漏的最佳组合为：① 开启系统「私人 DNS」强制 DoT 加密 ② 在 VPN 设置中开启「始终开启 VPN + 阻断未通过 VPN 的连接」③ 开启本应用后台断线守护。',
                    style: TextStyle(
                      fontSize: 12.5,
                      color: AppColors.textSecondary,
                      height: 1.45,
                    ),
                  ),
                  const SizedBox(height: 12),
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 10,
                    ),
                    decoration: BoxDecoration(
                      color: AppColors.surfaceElevated,
                      borderRadius: BorderRadius.circular(12),
                      border: Border.all(color: AppColors.border),
                    ),
                    child: Row(
                      children: [
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              const Text(
                                '推荐私人 DNS 主机名 (DoT)',
                                style: TextStyle(
                                  fontSize: 11.5,
                                  color: AppColors.textSecondary,
                                ),
                              ),
                              const SizedBox(height: 2),
                              Text(
                                activeProvider.dotHostname,
                                style: const TextStyle(
                                  fontFamily: 'monospace',
                                  fontSize: 14,
                                  fontWeight: FontWeight.w700,
                                  color: AppColors.accent,
                                ),
                              ),
                            ],
                          ),
                        ),
                        IconButton(
                          tooltip: '复制主机名',
                          icon: const Icon(Icons.copy_rounded, size: 20),
                          onPressed: () async {
                            await Clipboard.setData(
                              ClipboardData(text: activeProvider.dotHostname),
                            );
                            onShowMessage(
                              '已复制 ${activeProvider.dotHostname}，请在「私人 DNS」中粘贴',
                            );
                          },
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 12),
                  Row(
                    children: [
                      Expanded(
                        child: FilledButton.icon(
                          onPressed: () async {
                            await Clipboard.setData(
                              ClipboardData(text: activeProvider.dotHostname),
                            );
                            final ok = await controller.openSystemDnsSettings();
                            onShowMessage(
                              ok
                                  ? '已复制 ${activeProvider.dotHostname} 并打开网络设置 → 私人 DNS'
                                  : '已复制主机名，请手动进入系统设置 → 网络与互联网 → 私人 DNS',
                            );
                          },
                          icon: const Icon(Icons.dns_rounded, size: 18),
                          label: const Text('配置私人 DNS'),
                        ),
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: OutlinedButton.icon(
                          onPressed: () async {
                            final ok = await controller.openSystemVpnSettings();
                            if (!ok) {
                              onShowMessage('请手动前往系统设置 → VPN，开启「阻断无 VPN 连接」');
                            }
                          },
                          icon: const Icon(Icons.vpn_key_rounded, size: 18),
                          label: const Text('VPN 断网保护'),
                        ),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),

          const SizedBox(height: 16),

          // Optional Android Root iptables DNS Kill-Switch
          Card(
            child: ExpansionTile(
              leading: Icon(
                Icons.terminal_rounded,
                color: snapshot.rootFirewallActive
                    ? AppColors.safe
                    : (snapshot.rootAvailable
                        ? AppColors.warning
                        : AppColors.textSecondary),
              ),
              title: const Text(
                '高级：Android Root iptables 硬拦截',
                style: TextStyle(fontWeight: FontWeight.w700, fontSize: 14.5),
              ),
              subtitle: Text(
                snapshot.rootAvailable
                    ? (snapshot.rootFirewallActive
                        ? '已获得 Root · VPN_DNS_GUARD 链拦截生效中'
                        : '检测到 Root 权限 · 可启用内核级明文 DNS 阻断')
                    : '未检测到 Root (su) 权限 · 仅 Root 设备可用',
                style: const TextStyle(
                  fontSize: 12,
                  color: AppColors.textSecondary,
                ),
              ),
              childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
              children: [
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: const Text('阻断非 VPN 的全部 IPv6 流量'),
                  subtitle: const Text(
                    '防止双栈网络下 IPv6 绕过 VPN 隧道造成旁路泄漏',
                    style: TextStyle(
                        fontSize: 12, color: AppColors.textSecondary),
                  ),
                  value: settings.blockIpv6InRootFirewall,
                  onChanged: (v) => controller.updateSettings(
                    settings.copyWith(blockIpv6InRootFirewall: v),
                  ),
                ),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: const Text('放行加密 DoT (TCP 853)'),
                  subtitle: const Text(
                    '关闭时将连同非 VPN 的 853 端口一并阻断（更严格）',
                    style: TextStyle(
                        fontSize: 12, color: AppColors.textSecondary),
                  ),
                  value: settings.allowDotInRootFirewall,
                  onChanged: (v) => controller.updateSettings(
                    settings.copyWith(allowDotInRootFirewall: v),
                  ),
                ),
                const SizedBox(height: 8),
                Container(
                  width: double.infinity,
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: AppColors.bg,
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: AppColors.border),
                  ),
                  child: Text(
                    'iptables 独立链策略 (VPN_DNS_GUARD)：\n'
                    '• 放行 lo / tun+ / wg+ / ppp+ / tailscale+\n'
                    '• DROP 非 VPN 接口的 UDP/TCP 53\n'
                    '• ${settings.allowDotInRootFirewall ? "放行" : "DROP 非 VPN"} TCP 853 (DoT)\n'
                    '• ip6tables ${settings.blockIpv6InRootFirewall ? "DROP 全部非 VPN IPv6" : "仅 DROP 非 VPN 53"}',
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 11.5,
                      color: AppColors.textSecondary,
                      height: 1.5,
                    ),
                  ),
                ),
                const SizedBox(height: 12),
                SizedBox(
                  width: double.infinity,
                  child: FilledButton.icon(
                    onPressed: controller.isBusy
                        ? null
                        : () async {
                            final enable = !snapshot.rootFirewallActive;
                            final res =
                                await controller.toggleRootFirewall(enable);
                            onShowMessage(res.message);
                          },
                    style: FilledButton.styleFrom(
                      backgroundColor: snapshot.rootFirewallActive
                          ? AppColors.leaked
                          : AppColors.safe,
                      foregroundColor: AppColors.bg,
                    ),
                    icon: Icon(
                      snapshot.rootFirewallActive
                          ? Icons.power_settings_new_rounded
                          : Icons.shield_rounded,
                    ),
                    label: Text(
                      snapshot.rootFirewallActive
                          ? '关闭并清理 iptables 规则'
                          : '启用 Root iptables DNS 硬拦截',
                      style: const TextStyle(fontWeight: FontWeight.w700),
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 20),
        ],

        const SectionHeader(title: '3. 告警与自动化监测'),
        Card(
          child: Column(
            children: [
              SwitchListTile(
                title: const Text('VPN 意外断开告警'),
                subtitle: const Text(
                  'VPN 虚拟网卡消失时立即发送高优先级通知',
                  style: TextStyle(
                    fontSize: 12,
                    color: AppColors.textSecondary,
                  ),
                ),
                value: settings.alertOnVpnDrop,
                onChanged: (v) => controller.updateSettings(
                  settings.copyWith(alertOnVpnDrop: v),
                ),
              ),
              const Divider(height: 1),
              SwitchListTile(
                title: const Text('系统 DNS 异常变更告警'),
                subtitle: const Text(
                  '未开启加密 DNS 且系统解析服务器变化时通知提醒',
                  style: TextStyle(
                    fontSize: 12,
                    color: AppColors.textSecondary,
                  ),
                ),
                value: settings.alertOnDnsChange,
                onChanged: (v) => controller.updateSettings(
                  settings.copyWith(alertOnDnsChange: v),
                ),
              ),
              const Divider(height: 1),
              SwitchListTile(
                title: const Text('切网 / VPN 变动时自动复检'),
                subtitle: const Text(
                  '网络接口发生切换时自动触发一次 DNS 泄漏探测',
                  style: TextStyle(
                    fontSize: 12,
                    color: AppColors.textSecondary,
                  ),
                ),
                value: settings.autoScanOnNetworkChange,
                onChanged: (v) => controller.updateSettings(
                  settings.copyWith(autoScanOnNetworkChange: v),
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildProviderTile(
    BuildContext context, {
    required DnsProviderPreset preset,
    required bool selected,
  }) {
    return ListTile(
      leading: Icon(
        selected
            ? Icons.radio_button_checked_rounded
            : Icons.radio_button_unchecked_rounded,
        color: selected ? AppColors.accent : AppColors.textSecondary,
      ),
      title: Row(
        children: [
          Text(
            preset.name,
            style: const TextStyle(fontWeight: FontWeight.w600),
          ),
          if (preset.zeroLog) ...[
            const SizedBox(width: 8),
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
              decoration: BoxDecoration(
                color: AppColors.safe.withValues(alpha: 0.14),
                borderRadius: BorderRadius.circular(6),
              ),
              child: const Text(
                '零日志',
                style: TextStyle(
                  fontSize: 10.5,
                  color: AppColors.safe,
                  fontWeight: FontWeight.w600,
                ),
              ),
            ),
          ],
        ],
      ),
      subtitle: Text(
        '${preset.dotHostname} · ${preset.description}',
        style: const TextStyle(
          fontSize: 12,
          color: AppColors.textSecondary,
        ),
      ),
      onTap: () {
        controller.updateSettings(
          controller.settings.copyWith(selectedProviderId: preset.id),
        );
      },
    );
  }

  Future<void> _showCustomDnsDialog(BuildContext context) async {
    final settings = controller.settings;
    final dohCtrl = TextEditingController(text: settings.customDohUrl);
    final dotCtrl = TextEditingController(text: settings.customDotHost);
    final ipsCtrl =
        TextEditingController(text: settings.customBootstrapIps.join(', '));

    final saved = await showDialog<bool>(
      context: context,
      builder: (dialogContext) {
        return AlertDialog(
          backgroundColor: AppColors.surface,
          title: const Text('自定义加密 DNS 服务器'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              TextField(
                controller: dohCtrl,
                decoration: const InputDecoration(
                  labelText: 'DoH URL (https://...)',
                  hintText: 'https://dns.example.com/dns-query',
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: dotCtrl,
                decoration: const InputDecoration(
                  labelText: 'DoT 主机名',
                  hintText: 'dns.example.com',
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: ipsCtrl,
                decoration: const InputDecoration(
                  labelText: '引导 IP（逗号分隔，可选）',
                  hintText: '1.1.1.1, 1.0.0.1',
                ),
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(dialogContext).pop(false),
              child: const Text('取消'),
            ),
            FilledButton(
              onPressed: () => Navigator.of(dialogContext).pop(true),
              child: const Text('保存'),
            ),
          ],
        );
      },
    );

    if (saved == true) {
      final parsedIps = ipsCtrl.text
          .split(',')
          .map((e) => e.trim())
          .where((e) => e.isNotEmpty)
          .toList();
      await controller.updateSettings(
        settings.copyWith(
          selectedProviderId: 'custom',
          customDohUrl: dohCtrl.text.trim(),
          customDotHost: dotCtrl.text.trim(),
          customBootstrapIps: parsedIps,
        ),
      );
      onShowMessage('已保存自定义加密 DNS 配置');
    }

    dohCtrl.dispose();
    dotCtrl.dispose();
    ipsCtrl.dispose();
  }
}
