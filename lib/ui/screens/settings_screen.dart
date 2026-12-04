import 'package:material_ui/material_ui.dart';

import '../../state/app_controller.dart';

/// Settings screen: Notification Monitoring, monitored apps, language,
/// privacy & data retention, theme, and backend account management.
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
  late final TextEditingController _urlController;
  final TextEditingController _emailController = TextEditingController();
  final TextEditingController _passwordController = TextEditingController();

  @override
  void initState() {
    super.initState();
    _urlController = TextEditingController(
      text: widget.controller.backendBaseUrl,
    );
  }

  @override
  void dispose() {
    _urlController.dispose();
    _emailController.dispose();
    _passwordController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final controller = widget.controller;
    final caps = controller.capabilities;

    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Text(
          'Account & Backend',
          style: Theme.of(context).textTheme.titleSmall,
        ),
        const SizedBox(height: 8),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                TextField(
                  controller: _urlController,
                  decoration: const InputDecoration(
                    labelText: 'Backend API URL',
                    hintText: 'http://10.0.2.2:8000',
                  ),
                  onSubmitted: controller.setBackendBaseUrl,
                ),
                const SizedBox(height: 12),
                if (controller.isAuthenticated) ...[
                  Text(
                    'Signed in as ${controller.session!.email}',
                    style: const TextStyle(fontWeight: FontWeight.w600),
                  ),
                  const SizedBox(height: 8),
                  OutlinedButton.icon(
                    onPressed: controller.logout,
                    icon: const Icon(Icons.logout),
                    label: const Text('Sign Out'),
                  ),
                ] else ...[
                  TextField(
                    controller: _emailController,
                    keyboardType: TextInputType.emailAddress,
                    decoration: const InputDecoration(labelText: 'Email'),
                  ),
                  const SizedBox(height: 8),
                  TextField(
                    controller: _passwordController,
                    obscureText: true,
                    decoration: const InputDecoration(
                      labelText: 'Password (min 8 chars)',
                    ),
                  ),
                  if (controller.authError != null) ...[
                    const SizedBox(height: 8),
                    Text(
                      controller.authError!,
                      style: TextStyle(
                        color: Theme.of(context).colorScheme.error,
                      ),
                    ),
                  ],
                  const SizedBox(height: 12),
                  Row(
                    children: [
                      Expanded(
                        child: FilledButton(
                          onPressed: () {
                            controller.setBackendBaseUrl(_urlController.text);
                            controller.login(
                              _emailController.text.trim(),
                              _passwordController.text,
                            );
                          },
                          child: const Text('Sign In'),
                        ),
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: OutlinedButton(
                          onPressed: () {
                            controller.setBackendBaseUrl(_urlController.text);
                            controller.register(
                              _emailController.text.trim(),
                              _passwordController.text,
                            );
                          },
                          child: const Text('Register'),
                        ),
                      ),
                    ],
                  ),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 16),
        Text(
          'Notification Monitoring',
          style: Theme.of(context).textTheme.titleSmall,
        ),
        const SizedBox(height: 8),
        Card(
          child: Column(
            children: [
              SwitchListTile(
                title: const Text('Enable Notification Screening'),
                subtitle: const Text(
                  'Inspects visible previews on-device only. Never uploads automatically.',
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
          'Monitored Messaging Apps',
          style: Theme.of(context).textTheme.titleSmall,
        ),
        const SizedBox(height: 8),
        Card(
          child: Column(
            children: [
              for (final app in controller.monitoredApps)
                CheckboxListTile(
                  title: Text(app.displayName),
                  subtitle: Text(app.packageName),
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
          'Privacy, Retention & Appearance',
          style: Theme.of(context).textTheme.titleSmall,
        ),
        const SizedBox(height: 8),
        Card(
          child: Column(
            children: [
              ListTile(
                title: const Text('Data Retention Period'),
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
        const SizedBox(height: 16),
        Card(
          child: ListTile(
            leading: const Icon(Icons.devices_outlined),
            title: const Text('Platform Architecture'),
            subtitle: Text(caps.platformSummary),
          ),
        ),
      ],
    );
  }
}
