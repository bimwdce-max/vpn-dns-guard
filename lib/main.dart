import 'package:material_ui/material_ui.dart';

import 'core/state/guard_controller.dart';
import 'ui/home_shell.dart';
import 'ui/theme/app_theme.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const VpnDnsGuardApp());
}

class VpnDnsGuardApp extends StatefulWidget {
  const VpnDnsGuardApp({super.key, this.controller});

  final GuardController? controller;

  @override
  State<VpnDnsGuardApp> createState() => _VpnDnsGuardAppState();
}

class _VpnDnsGuardAppState extends State<VpnDnsGuardApp> {
  late final GuardController _controller;
  late final bool _ownsController;

  @override
  void initState() {
    super.initState();
    _ownsController = widget.controller == null;
    _controller = widget.controller ?? GuardController();
    _controller.initialize();
  }

  @override
  void dispose() {
    if (_ownsController) {
      _controller.dispose();
    }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'VPN DNS Guard',
      debugShowCheckedModeBanner: false,
      theme: AppTheme.dark(),
      home: HomeShell(controller: _controller),
    );
  }
}
