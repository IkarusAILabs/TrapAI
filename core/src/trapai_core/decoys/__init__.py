"""Decoys: synthetic resources that no legitimate work needs."""

from .content import FILE_TYPES, DecoyContent, generate
from .manager import Decoy, DecoyError, DecoyManager, DecoyState

__all__ = [
    "FILE_TYPES", "Decoy", "DecoyContent", "DecoyError", "DecoyManager", "DecoyState", "generate",
]
