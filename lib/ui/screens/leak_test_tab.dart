/// Interactive DNS & IPv6 leak test console displaying public egress comparison,
/// captured recursive DNS resolvers, DoH latency, and actionable findings.
library;

import 'package:material_ui/material_ui.dart';

import '../../core/models/dns_models.dart';
import '../../core/state/guard_controller.dart';
import '../theme/app_theme.dart';
import '../widgets/guard_widgets.dart';

class LeakTestTab extends StatelessWidget {
  const LeakTestTab({
    super.key,
    required this.controller,
  });

  final GuardController controller;

  @override
  Widget build(BuildContext context) {
    final report = controller.latestReport;

    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 12, 16, 28),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    const Icon(Icons.troubleshoot_rounded,
                        color: AppColors.accent),
                    const SizedBox(width: 8),
                    const Expanded(
                      child: Text(
                        '多子域 DNS + IPv6 深度泄漏检测',
                        style: TextStyle(
                          fontSize: 16,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                    ),
                    if (report != null)
                      SeverityPill(severity: report.severity),
                  ],
                ),
                const SizedBox(height: 8),
                const Text(
                  '通过向随机子域发起系统级 DNS 查询，捕获设备真实使用的递归 DNS 服务器，并与公网 IPv4 / IPv6 出口归属地和 ASN 进行交叉比对。',
                  style: TextStyle(
                    fontSize: 12.5,
                    color: AppColors.textSecondary,
                    height: 1.45,
                  ),
                ),
                if (controller.isScanning) ...[
                  const SizedBox(height: 14),
                  const LinearProgressIndicator(
                    borderRadius: BorderRadius.all(Radius.circular(8)),
                  ),
                  const SizedBox(height: 8),
                  Text(
                    controller.scanPhase.labelZh,
                    style: const TextStyle(
                      fontSize: 12.5,
                      color: AppColors.accent,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ],
                const SizedBox(height: 14),
                SizedBox(
                  width: double.infinity,
                  child: FilledButton.icon(
                    onPressed:
                        controller.isScanning ? null : controller.runLeakScan,
                    icon: const Icon(Icons.play_arrow_rounded),
                    label: Text(
                      controller.isScanning ? '正在探测中...' : '运行完整泄漏检测',
                      style: const TextStyle(fontWeight: FontWeight.w700),
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),

        if (report == null && !controller.isScanning) ...[
          const SizedBox(height: 36),
          const Center(
            child: Column(
              children: [
                Icon(
                  Icons.radar_rounded,
                  size: 56,
                  color: AppColors.textSecondary,
                ),
                SizedBox(height: 12),
                Text(
                  '尚未运行泄漏检测',
                  style: TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.w700,
                    color: AppColors.textPrimary,
                  ),
                ),
                SizedBox(height: 6),
                Text(
                  '连接你的 VPN 后点击上方按钮，即可验证是否存在 DNS 或 IPv6 泄漏。',
                  textAlign: TextAlign.center,
                  style: TextStyle(
                    fontSize: 13,
                    color: AppColors.textSecondary,
                  ),
                ),
              ],
            ),
          ),
        ],

        if (report != null) ...[
          const SizedBox(height: 20),
          SectionHeader(
            title: '公网出口对比',
            trailing: Text(
              'DoH 直连: ${report.dohDirectCheckOk ? "${report.dohLatencyMs ?? 0}ms" : "超时"}',
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w600,
                color: report.dohDirectCheckOk
                    ? AppColors.safe
                    : AppColors.warning,
              ),
            ),
          ),
          _EgressCard(
            label: 'IPv4 公网出口',
            info: report.ipv4Egress,
            emptyMessage: '未获取到公网 IPv4 地址（请检查网络连接）',
          ),
          const SizedBox(height: 10),
          _EgressCard(
            label: 'IPv6 公网出口',
            info: report.ipv6Egress,
            emptyMessage: '未暴露公网 IPv6（无 IPv6 旁路泄漏风险）',
            emptyIsGood: true,
          ),

          const SizedBox(height: 20),
          SectionHeader(
            title: '捕获到的递归 DNS 解析器 (${report.detectedResolvers.length})',
          ),
          if (report.detectedResolvers.isEmpty)
            const Card(
              child: Padding(
                padding: EdgeInsets.all(16),
                child: Text(
                  '未捕获到远程 DNS 解析器记录（可能当前处于离线环境或探测端点被拦截）。已根据本机接口状态完成本地风险评估。',
                  style: TextStyle(
                    fontSize: 13,
                    color: AppColors.textSecondary,
                  ),
                ),
              ),
            )
          else
            Card(
              child: Column(
                children: [
                  for (var i = 0; i < report.detectedResolvers.length; i++) ...[
                    if (i > 0) const Divider(height: 1),
                    _ResolverTile(node: report.detectedResolvers[i]),
                  ],
                ],
              ),
            ),

          const SizedBox(height: 20),
          SectionHeader(title: '安全诊断与修复建议 (${report.findings.length})'),
          for (final finding in report.findings) ...[
            _FindingCard(finding: finding),
            const SizedBox(height: 10),
          ],
        ],
      ],
    );
  }
}

class _EgressCard extends StatelessWidget {
  const _EgressCard({
    required this.label,
    required this.info,
    required this.emptyMessage,
    this.emptyIsGood = false,
  });

  final String label;
  final EgressIpInfo? info;
  final String emptyMessage;
  final bool emptyIsGood;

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
                Text(
                  label,
                  style: const TextStyle(
                    fontSize: 12.5,
                    fontWeight: FontWeight.w700,
                    color: AppColors.textSecondary,
                  ),
                ),
                const Spacer(),
                if (info?.countryCode != null)
                  Container(
                    padding:
                        const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                    decoration: BoxDecoration(
                      color: AppColors.accent.withValues(alpha: 0.14),
                      borderRadius: BorderRadius.circular(6),
                    ),
                    child: Text(
                      '${info!.country ?? ''} (${info!.countryCode})',
                      style: const TextStyle(
                        fontSize: 11.5,
                        color: AppColors.accent,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
              ],
            ),
            const SizedBox(height: 6),
            if (info == null)
              Text(
                emptyMessage,
                style: TextStyle(
                  fontSize: 13,
                  color: emptyIsGood ? AppColors.safe : AppColors.textSecondary,
                ),
              )
            else ...[
              SelectableText(
                info!.ip,
                style: const TextStyle(
                  fontSize: 16,
                  fontWeight: FontWeight.w700,
                  fontFamily: 'monospace',
                ),
              ),
              const SizedBox(height: 4),
              Text(
                '${info!.displayOrg}${info!.asn != null ? ' · ${info!.asn}' : ''}',
                style: const TextStyle(
                  fontSize: 12.5,
                  color: AppColors.textSecondary,
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _ResolverTile extends StatelessWidget {
  const _ResolverTile({required this.node});

  final DnsResolverNode node;

  @override
  Widget build(BuildContext context) {
    final trusted = node.isKnownEncryptedProvider;
    return ListTile(
      leading: Icon(
        trusted ? Icons.verified_rounded : Icons.dns_outlined,
        color: trusted ? AppColors.safe : AppColors.accent,
      ),
      title: Text(
        node.ip,
        style: const TextStyle(
          fontFamily: 'monospace',
          fontWeight: FontWeight.w700,
          fontSize: 14,
        ),
      ),
      subtitle: Text(
        '${node.country ?? node.countryCode ?? "未知地区"} · ${node.isp ?? node.asn ?? "未知运营商"}',
        style: const TextStyle(
          fontSize: 12.5,
          color: AppColors.textSecondary,
        ),
      ),
      trailing: trusted
          ? Container(
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
              decoration: BoxDecoration(
                color: AppColors.safe.withValues(alpha: 0.14),
                borderRadius: BorderRadius.circular(999),
              ),
              child: const Text(
                '受信任 DNS',
                style: TextStyle(
                  fontSize: 11,
                  color: AppColors.safe,
                  fontWeight: FontWeight.w600,
                ),
              ),
            )
          : null,
    );
  }
}

class _FindingCard extends StatelessWidget {
  const _FindingCard({required this.finding});

  final LeakFinding finding;

  @override
  Widget build(BuildContext context) {
    final color = AppColors.forSeverity(finding.severity);
    return Card(
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(color: color.withValues(alpha: 0.4)),
      ),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(
                  switch (finding.severity) {
                    LeakSeverity.safe => Icons.check_circle_rounded,
                    LeakSeverity.warning => Icons.warning_amber_rounded,
                    LeakSeverity.leaked => Icons.error_rounded,
                    LeakSeverity.unknown => Icons.info_outline_rounded,
                  },
                  color: color,
                  size: 18,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    finding.title,
                    style: TextStyle(
                      fontSize: 14,
                      fontWeight: FontWeight.w700,
                      color: color,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 6),
            Text(
              finding.detail,
              style: const TextStyle(
                fontSize: 12.5,
                color: AppColors.textPrimary,
                height: 1.45,
              ),
            ),
            const SizedBox(height: 8),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: AppColors.surfaceElevated,
                borderRadius: BorderRadius.circular(10),
              ),
              child: Text(
                '建议：${finding.recommendation}',
                style: const TextStyle(
                  fontSize: 12,
                  color: AppColors.textSecondary,
                  height: 1.4,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
