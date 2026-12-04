import 'package:material_ui/material_ui.dart';

import 'core/theme/app_theme.dart';
import 'state/app_controller.dart';
import 'ui/screens/history_screen.dart';
import 'ui/screens/home_screen.dart';
import 'ui/screens/investigation_screen.dart';
import 'ui/screens/scan_screen.dart';
import 'ui/screens/settings_screen.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const SecurlyApp());
}

/// Root widget for the Securly AI-Powered Scam Detector application.
class SecurlyApp extends StatefulWidget {
  const SecurlyApp({
    super.key,
    this.controller,
  });

  final AppController? controller;

  @override
  State<SecurlyApp> createState() => _SecurlyAppState();
}

class _SecurlyAppState extends State<SecurlyApp> with WidgetsBindingObserver {
  late final AppController _controller;
  late final bool _ownsController;
  int _selectedIndex = 0;

  @override
  void initState() {
    super.initState();
    _ownsController = widget.controller == null;
    _controller = widget.controller ?? AppController();
    WidgetsBinding.instance.addObserver(this);
    _controller.addListener(_onControllerChanged);
    _controller.initialize();
  }

  void _onControllerChanged() {
    if (_controller.activeSharedItem != null && _selectedIndex != 1) {
      _selectedIndex = 1;
    }
    if (mounted) {
      setState(() {});
    }
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) {
      _controller.refreshPlatformState();
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _controller.removeListener(_onControllerChanged);
    if (_ownsController) {
      _controller.dispose();
    }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final destinations = [
      HomeScreen(
        controller: _controller,
        onNavigateToScan: () => setState(() => _selectedIndex = 1),
        onNavigateToSettings: () => setState(() => _selectedIndex = 4),
      ),
      ScanScreen(
        controller: _controller,
        onInvestigationStarted: () => setState(() => _selectedIndex = 2),
        onNavigateToSettings: () => setState(() => _selectedIndex = 4),
      ),
      InvestigationScreen(controller: _controller),
      HistoryScreen(controller: _controller),
      SettingsScreen(controller: _controller),
    ];

    return MaterialApp(
      title: 'Securly',
      debugShowCheckedModeBanner: false,
      theme: AppTheme.light(),
      darkTheme: AppTheme.dark(),
      themeMode: _controller.themeMode,
      home: Scaffold(
        appBar: AppBar(
          title: const Text('Securly'),
        ),
        body: destinations[_selectedIndex],
        bottomNavigationBar: NavigationBar(
          selectedIndex: _selectedIndex,
          onDestinationSelected: (index) {
            setState(() => _selectedIndex = index);
          },
          destinations: const [
            NavigationDestination(
              icon: Icon(Icons.shield_outlined),
              selectedIcon: Icon(Icons.shield),
              label: 'Home',
            ),
            NavigationDestination(
              icon: Icon(Icons.search_outlined),
              selectedIcon: Icon(Icons.search),
              label: 'Scan',
            ),
            NavigationDestination(
              icon: Icon(Icons.radar_outlined),
              selectedIcon: Icon(Icons.radar),
              label: 'Investigate',
            ),
            NavigationDestination(
              icon: Icon(Icons.history_outlined),
              selectedIcon: Icon(Icons.history),
              label: 'History',
            ),
            NavigationDestination(
              icon: Icon(Icons.settings_outlined),
              selectedIcon: Icon(Icons.settings),
              label: 'Settings',
            ),
          ],
        ),
      ),
    );
  }
}
