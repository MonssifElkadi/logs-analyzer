# TraceBack `ai/` Module (Reserved for Future Integration)

The initial MVP of TraceBack is **100% deterministic and rule-based**.

This package defines the read-only boundary (`AIInvestigationContext`, `BaseAIAssistant`, `AIInsightResponse`) for a future AI assistant that can:

- Receive immutable snapshots of normalized events, detection findings, correlated event groups, chronological timelines, and evidence references.
- Summarize incidents, explain existing rule-based detections, and propose defensive next steps.
- Never alter original rule-based findings or fabricate evidence.
