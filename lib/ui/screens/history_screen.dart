import 'package:material_ui/material_ui.dart';

import '../../domain/models/investigation_models.dart';
import '../../state/app_controller.dart';
import 'results_screen.dart';

/// Searchable and filterable Scan History screen (Phase 4).
class HistoryScreen extends StatefulWidget {
  const HistoryScreen({
    super.key,
    required this.controller,
  });

  final AppController controller;

  @override
  State<HistoryScreen> createState() => _HistoryScreenState();
}

class _HistoryScreenState extends State<HistoryScreen> {
  final TextEditingController _searchController = TextEditingController();
  String? _selectedVerdict;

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
    if (!widget.controller.isAuthenticated) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Text(
            'Sign in under Settings -> Account Management to view synced investigation history.',
            textAlign: TextAlign.center,
            style: Theme.of(context).textTheme.bodyMedium,
          ),
        ),
      );
    }

    final items = widget.controller.historyItems;

    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 8),
          child: TextField(
            controller: _searchController,
            decoration: InputDecoration(
              labelText: 'Search investigations',
              prefixIcon: const Icon(Icons.search),
              suffixIcon: IconButton(
                icon: const Icon(Icons.refresh),
                onPressed: _applyFilter,
              ),
            ),
            onSubmitted: (_) => _applyFilter(),
          ),
        ),
        SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          padding: const EdgeInsets.symmetric(horizontal: 16),
          child: Row(
            children: [
              FilterChip(
                label: const Text('All'),
                selected: _selectedVerdict == null,
                onSelected: (_) {
                  setState(() => _selectedVerdict = null);
                  _applyFilter();
                },
              ),
              const SizedBox(width: 8),
              for (final verdict in InvestigationVerdict.values) ...[
                FilterChip(
                  label: Text(verdict.label),
                  selected: _selectedVerdict == verdict.label,
                  onSelected: (_) {
                    setState(() => _selectedVerdict = verdict.label);
                    _applyFilter();
                  },
                ),
                const SizedBox(width: 8),
              ],
            ],
          ),
        ),
        const SizedBox(height: 8),
        if (widget.controller.historyLoading)
          const LinearProgressIndicator(),
        Expanded(
          child: items.isEmpty
              ? Center(
                  child: Text(
                    'No investigations found.',
                    style: Theme.of(context).textTheme.bodyMedium,
                  ),
                )
              : ListView.builder(
                  padding: const EdgeInsets.all(16),
                  itemCount: items.length,
                  itemBuilder: (context, index) {
                    final item = items[index];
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
