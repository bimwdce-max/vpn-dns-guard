/// Main 4-tab application shell connecting Dashboard, Leak Test, Protection,
/// and Audit Logs screens.
library;

import 'package:material_ui/material_ui.dart';

import '../core/state/guard_controller.dart';
import 'screens/dashboard_tab.dart';
import 'screens/leak_test_tab.dart';
import 'screens/logs_tab.dart';
import 'screens/protection_tab.dart';
import 'theme/app_theme.dart';

class HomeShell extends StatefulWidget {
  const HomeShell({super.key, required this.controller});

  final GuardController controller;

  @override
  State<HomeShell> createState() => _HomeShellState();
}

class _HomeShellState extends State<HomeShell> {
  int _selectedIndex = 0;

  void _showMessage(String message) {
    if (!mounted || message.trim().isEmpty) return;
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(SnackBar(content: Text(message)));
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: widget.controller,
      builder: (context, _) {
        final snapshot = widget.controller.snapshot;
        return Scaffold(
          appBar: AppBar(
            title: const Row(
              children: [
                Icon(Icons.shield_rounded, color: AppColors.accent, size: 22),
                SizedBox(width: 8),
                Text(
                  'VPN DNS Guard',
                  style: TextStyle(fontWeight: FontWeight.w800, fontSize: 18),
                ),
              ],
            ),
            actions: [
              Padding(
                padding: const EdgeInsets.only(right: 12),
                child: Chip(
                  visualDensity: VisualDensity.compact,
                  backgroundColor: (snapshot.vpnActive
                          ? AppColors.safe
                          : AppColors.warning)
                      .withValues(alpha: 0.14),
                  side: BorderSide(
                    color: (snapshot.vpnActive
                            ? AppColors.safe
                            : AppColors.warning)
                        .withValues(alpha: 0.45),
                  ),
                  label: Text(
                    snapshot.vpnActive ? 'VPN 已连' : 'VPN 未连',
                    style: TextStyle(
                      fontSize: 11.5,
                      fontWeight: FontWeight.w700,
                      color: snapshot.vpnActive
                          ? AppColors.safe
                          : AppColors.warning,
                    ),
                  ),
                ),
              ),
            ],
          ),
          body: IndexedStack(
            index: _selectedIndex,
            children: [
              DashboardTab(
                controller: widget.controller,
                onNavigateTab: (index) => setState(() => _selectedIndex = index),
                onShowMessage: _showMessage,
              ),
              LeakTestTab(controller: widget.controller),
              ProtectionTab(
                controller: widget.controller,
                onShowMessage: _showMessage,
              ),
              LogsTab(controller: widget.controller),
            ],
          ),
          bottomNavigationBar: NavigationBar(
            selectedIndex: _selectedIndex,
            onDestinationSelected: (idx) =>
                setState(() => _selectedIndex = idx),
            destinations: const [
              NavigationDestination(
                icon: Icon(Icons.dashboard_outlined),
                selectedIcon: Icon(Icons.dashboard_rounded),
                label: '总览',
              ),
              NavigationDestination(
                icon: Icon(Icons.radar_outlined),
                selectedIcon: Icon(Icons.radar_rounded),
                label: '泄漏检测',
              ),
              NavigationDestination(
                icon: Icon(Icons.security_outlined),
                selectedIcon: Icon(Icons.security_rounded),
                label: '防护配置',
              ),
              NavigationDestination(
                icon: Icon(Icons.receipt_long_outlined),
                selectedIcon: Icon(Icons.receipt_long_rounded),
                label: '监控日志',
              ),
            ],
          ),
        );
      },
    );
  }
}
