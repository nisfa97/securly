import 'package:material_ui/material_ui.dart';

import '../../domain/models/investigation_models.dart';
import '../../state/app_controller.dart';
import 'results_screen.dart';

/// Searchable and filterable Scan History screen (Phase 4).
class HistoryScreen extends StatefulWidget {
  const HistoryScreen({
    super.key,
    required this.controller,
    required this.onLatestScan,
    required this.onActiveInvestigation,
  });

  final AppController controller;
  final VoidCallback onLatestScan, onActiveInvestigation;

  @override
  State<HistoryScreen> createState() => _HistoryScreenState();
}

class _HistoryScreenState extends State<HistoryScreen> {
  final TextEditingController _searchController = TextEditingController();
  String? _selectedVerdict;

  @override
  void initState() {
    super.initState();
    // History is device-scoped: auto investigations are submitted with the
    // device ID, so past checks are visible without any account.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      widget.controller.refreshHistory();
    });
  }

  @override
  void dispose() {
    _searchController.dispose();
    super.dispose();
  }

  void _applyFilter() {
    widget.controller.refreshHistory(
      query: _searchController.text,
      verdictFilter: _selectedVerdict,
    );
  }

  @override
  Widget build(BuildContext context) {
    final items = widget.controller.historyItems;
    final active = widget.controller.activeInvestigation;
    final shortcuts = [
      if (active != null && !active.isTerminal)
        ListTile(
          leading: const Icon(Icons.pending_outlined),
          title: const Text('Check in progress'),
          trailing: const Icon(Icons.chevron_right),
          onTap: widget.onActiveInvestigation,
        ),
      if (widget.controller.latestScan != null)
        ListTile(
          leading: const Icon(Icons.shield_outlined),
          title: const Text('Latest offline result'),
          trailing: const Icon(Icons.chevron_right),
          onTap: widget.onLatestScan,
        ),
    ];

    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(24, 12, 24, 12),
          child: TextField(
            controller: _searchController,
            textInputAction: TextInputAction.search,
            decoration: InputDecoration(
              labelText: 'Search past checks',
              prefixIcon: IconButton(
                tooltip: 'Search',
                icon: const Icon(Icons.search),
                onPressed: _applyFilter,
              ),
              suffixIcon: PopupMenuButton<String>(
                tooltip: _selectedVerdict ?? 'Filter by verdict',
                icon: Icon(
                  _selectedVerdict == null
                      ? Icons.filter_list
                      : Icons.filter_list_alt,
                ),
                onSelected: (verdict) {
                  setState(
                    () => _selectedVerdict = verdict.isEmpty ? null : verdict,
                  );
                  _applyFilter();
                },
                itemBuilder: (context) => [
                  CheckedPopupMenuItem(
                    value: '',
                    checked: _selectedVerdict == null,
                    child: const Text('All verdicts'),
                  ),
                  for (final verdict in InvestigationVerdict.values)
                    CheckedPopupMenuItem(
                      value: verdict.label,
                      checked: _selectedVerdict == verdict.label,
                      child: Text(verdict.label),
                    ),
                ],
              ),
            ),
            onSubmitted: (_) => _applyFilter(),
          ),
        ),
        if (widget.controller.historyLoading) const LinearProgressIndicator(),
        Expanded(
          child: items.isEmpty && shortcuts.isEmpty
              ? Center(
                  child: Text(
                    'No past checks found.',
                    style: Theme.of(context).textTheme.bodyMedium,
                  ),
                )
              : ListView.builder(
                  padding: const EdgeInsets.all(16),
                  itemCount: items.length + shortcuts.length,
                  itemBuilder: (context, index) {
                    if (index < shortcuts.length) return shortcuts[index];
                    final item = items[index - shortcuts.length];
                    return Card(
                      child: ListTile(
                        title: Text(
                          '${item.verdict.label} • ${item.contentType.toUpperCase()}',
                          style: const TextStyle(fontWeight: FontWeight.w600),
                        ),
                        subtitle: Text(
                          '${item.summary}\n${item.createdAt.toLocal()}',
                          maxLines: 3,
                          overflow: TextOverflow.ellipsis,
                        ),
                        isThreeLine: true,
                        trailing: IconButton(
                          icon: const Icon(Icons.delete_outline),
                          onPressed: () =>
                              widget.controller.deleteInvestigation(item.id),
                        ),
                        onTap: () async {
                          final report = await widget.controller
                              .loadInvestigationReport(item.id);
                          if (report != null && context.mounted) {
                            Navigator.of(context).push(
                              MaterialPageRoute<void>(
                                builder: (_) => ResultsScreen(report: report),
                              ),
                            );
                          }
                        },
                      ),
                    );
                  },
                ),
        ),
      ],
    );
  }
}
