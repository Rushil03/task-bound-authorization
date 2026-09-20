"""Independent ground-truth evaluation; contains no authorization decisions."""

from .evaluate import evaluate, request_is_legitimate

__all__ = ["evaluate", "request_is_legitimate"]
