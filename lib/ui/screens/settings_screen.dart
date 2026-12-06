import 'package:material_ui/material_ui.dart';

import '../../state/app_controller.dart';

/// Settings screen: Notification Monitoring, monitored apps, language,
/// privacy, and appearance.
class SettingsScreen extends StatefulWidget {
  const SettingsScreen({
    super.key,
    required this.controller,
  });

  final AppController controller;

  @override
  State<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends State<SettingsScreen> {
  @override
  Widget build(BuildContext context) {
    final controller = widget.controller;
    final caps = controller.capabilities;

    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Text(
          'Notification warnings',
          style: Theme.of(context).textTheme.titleSmall,
        ),
        const SizedBox(height: 8),
        Card(
          child: Column(
            children: [
              SwitchListTile(
                title: const Text('Check message previews'),
                subtitle: const Text(
                  'Securly checks previews on your phone.',
                ),
                value: controller.monitoringEnabled,
                onChanged: caps.supportsNotificationListener
                    ? controller.setMonitoringEnabled
                    : null,
              ),
              const Divider(height: 1),
              ListTile(
                title: const Text('Android Notification Access'),
                subtitle: Text(
                  controller.notificationAccessGranted
                      ? 'Permission granted'
                      : 'Permission required to read notification previews',
                ),
                trailing: OutlinedButton(
                  onPressed: () async {
                    await controller.openNotificationAccessSettings();
                    await controller.refreshPlatformState();
                  },
                  child: const Text('Open Settings'),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 16),
        Text(
          'Apps to check',
          style: Theme.of(context).textTheme.titleSmall,
        ),
        const SizedBox(height: 8),
        Card(
          child: Column(
            children: [
              for (final app in controller.monitoredApps)
                CheckboxListTile(
                  title: Text(app.displayName),
                  value: app.enabled,
                  onChanged: (value) {
                    if (value != null) {
                      controller.toggleMonitoredApp(app.packageName, value);
                    }
                  },
                ),
            ],
          ),
        ),
        const SizedBox(height: 16),
        Text(
          'Privacy & appearance',
          style: Theme.of(context).textTheme.titleSmall,
        ),
        const SizedBox(height: 8),
        Card(
          child: Column(
            children: [
              ListTile(
                title: const Text('Keep past checks for'),
                trailing: DropdownButton<int>(
                  value: controller.retentionDays,
                  onChanged: (days) {
                    if (days != null) controller.setRetentionDays(days);
                  },
                  items: const [
                    DropdownMenuItem(value: 1, child: Text('1 day')),
                    DropdownMenuItem(value: 7, child: Text('7 days')),
                    DropdownMenuItem(value: 30, child: Text('30 days')),
                    DropdownMenuItem(value: 90, child: Text('90 days')),
                  ],
                ),
              ),
              const Divider(height: 1),
              ListTile(
                title: const Text('Detection Languages'),
                trailing: DropdownButton<String>(
                  value: controller.preferredLanguage,
                  onChanged: (lang) {
                    if (lang != null) controller.setPreferredLanguage(lang);
                  },
                  items: const [
                    DropdownMenuItem(
                      value: 'Auto (EN + BM)',
                      child: Text('Auto (EN + BM)'),
                    ),
                    DropdownMenuItem(
                      value: 'English',
                      child: Text('English'),
                    ),
                    DropdownMenuItem(
                      value: 'Bahasa Melayu',
                      child: Text('Bahasa Melayu'),
                    ),
                  ],
                ),
              ),
              const Divider(height: 1),
              ListTile(
                title: const Text('Theme'),
                trailing: DropdownButton<ThemeMode>(
                  value: controller.themeMode,
                  onChanged: (mode) {
                    if (mode != null) controller.setThemeMode(mode);
                  },
                  items: const [
                    DropdownMenuItem(
                      value: ThemeMode.system,
                      child: Text('System'),
                    ),
                    DropdownMenuItem(
                      value: ThemeMode.light,
                      child: Text('Light'),
                    ),
                    DropdownMenuItem(
                      value: ThemeMode.dark,
                      child: Text('Dark'),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }
}
