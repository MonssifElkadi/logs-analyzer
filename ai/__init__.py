"""Reserved module for future AI-assisted DFIR explanation and summarization.

No AI inference is implemented in the rule-based MVP.
"""

from ai.interface import (
    AIInsightResponse,
    AIInvestigationContext,
    BaseAIAssistant,
    NoOpAIAssistant,
)

__all__ = [
    "AIInsightResponse",
    "AIInvestigationContext",
    "BaseAIAssistant",
    "NoOpAIAssistant",
]
