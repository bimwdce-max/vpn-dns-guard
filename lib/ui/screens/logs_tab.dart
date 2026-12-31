/// Audit log screen displaying VPN state transitions, DNS changes, scan reports,
/// and firewall updates.
library;

import 'package:material_ui/material_ui.dart';

import '../../core/models/dns_models.dart';
import '../../core/models/guard_models.dart';
import '../../core/state/guard_controller.dart';
import '../theme/app_theme.dart';

class LogsTab extends StatefulWidget {
  const LogsTab({super.key, required this.controller});

  final GuardController controller;

  @override
  State<LogsTab> createState() => _LogsTabState();
}

class _LogsTabState extends State<LogsTab> {
  LeakSeverity? _filter;

  @override
  Widget build(BuildContext context) {
    final allLogs = widget.controller.logs;
    final filtered = _filter == null
        ? allLogs
        : allLogs.where((entry) => entry.severity == _filter).toList();

    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 10, 16, 6),
          child: Row(
            children: [
              Expanded(
                child: SingleChildScrollView(
                  scrollDirection: Axis.horizontal,
                  child: Row(
                    children: [
                      _FilterChip(
                        label: '全部 (${allLogs.length})',
                        selected: _filter == null,
                        onTap: () => setState(() => _filter = null),
                      ),
                      const SizedBox(width: 8),
                      _FilterChip(
                        label: '泄漏',
                        selected: _filter == LeakSeverity.leaked,
                        onTap: () =>
                            setState(() => _filter = LeakSeverity.leaked),
                      ),
                      const SizedBox(width: 8),
                      _FilterChip(
                        label: '风险',
                        selected: _filter == LeakSeverity.warning,
                        onTap: () =>
                            setState(() => _filter = LeakSeverity.warning),
                      ),
                      const SizedBox(width: 8),
                      _FilterChip(
                        label: '正常',
                        selected: _filter == LeakSeverity.safe,
                        onTap: () =>
                            setState(() => _filter = LeakSeverity.safe),
                      ),
                    ],
                  ),
                ),
              ),
              if (allLogs.isNotEmpty)
                IconButton(
                  tooltip: '清空日志',
                  onPressed: widget.controller.clearLogs,
                  icon: const Icon(Icons.delete_outline_rounded, size: 20),
                ),
            ],
          ),
        ),
        Expanded(
          child: filtered.isEmpty
              ? const Center(
                  child: Text(
                    '暂无匹配的监控记录',
                    style: TextStyle(color: AppColors.textSecondary),
                  ),
                )
              : ListView.separated(
                  padding: const EdgeInsets.fromLTRB(16, 6, 16, 28),
                  itemCount: filtered.length,
                  separatorBuilder: (_, _) => const SizedBox(height: 10),
                  itemBuilder: (context, index) {
                    return _LogCard(entry: filtered[index]);
                  },
                ),
        ),
      ],
    );
  }
}

class _FilterChip extends StatelessWidget {
  const _FilterChip({
    required this.label,
    required this.selected,
    required this.onTap,
  });

  final String label;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return ChoiceChip(
      label: Text(label),
      selected: selected,
      onSelected: (_) => onTap(),
      selectedColor: AppColors.accent.withValues(alpha: 0.2),
    );
  }
}

class _LogCard extends StatelessWidget {
  const _LogCard({required this.entry});

  final GuardLogEntry entry;

  @override
  Widget build(BuildContext context) {
    final color = AppColors.forSeverity(entry.severity);
    final hh = entry.timestamp.hour.toString().padLeft(2, '0');
    final mm = entry.timestamp.minute.toString().padLeft(2, '0');
    final ss = entry.timestamp.second.toString().padLeft(2, '0');

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Container(
              width: 10,
              height: 10,
              margin: const EdgeInsets.only(top: 5),
              decoration: BoxDecoration(
                color: color,
                shape: BoxShape.circle,
              ),
            ),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Expanded(
                        child: Text(
                          entry.title,
                          style: const TextStyle(
                            fontSize: 14,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                      ),
                      Text(
                        '$hh:$mm:$ss',
                        style: const TextStyle(
                          fontFamily: 'monospace',
                          fontSize: 11.5,
                          color: AppColors.textSecondary,
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 4),
                  Text(
                    entry.message,
                    style: const TextStyle(
                      fontSize: 12.5,
                      color: AppColors.textSecondary,
                      height: 1.4,
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}
