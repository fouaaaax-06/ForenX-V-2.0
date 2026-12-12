"""Pipeline error types."""

from __future__ import annotations


class PipelineError(Exception):
    """Base pipeline error."""


class PipelineInputError(PipelineError):
    """Raised when evidence cannot be parsed or validated."""


class PipelineStageError(PipelineError):
    """Raised when a pipeline stage fails."""

    def __init__(self, stage: str, message: str):
        self.stage = stage
        self.message = message
        super().__init__(f"{stage}: {message}")
