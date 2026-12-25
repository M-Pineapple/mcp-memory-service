"""Request-local error policy for reads preceding destructive maintenance."""

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Iterator

_strict_reads = ContextVar("mcp_storage_strict_reads", default=False)
_untracked_reads = ContextVar("mcp_storage_untracked_reads", default=False)


def should_raise_read_error() -> bool:
    """Whether this task must propagate read errors instead of empty fallbacks."""
    return _strict_reads.get()


@contextmanager
def strict_reads() -> Iterator[None]:
    """Prevent read failures looking like empty stores in this task only."""
    token = _strict_reads.set(True)
    try:
        yield
    finally:
        _strict_reads.reset(token)


def should_record_access() -> bool:
    """Whether reads in this task update access_count, last_accessed_at and
    access_queries on the returned memories."""
    return not _untracked_reads.get()


@contextmanager
def untracked_reads() -> Iterator[None]:
    """Keep reads in this task side-effect free (no access metadata writes)."""
    token = _untracked_reads.set(True)
    try:
        yield
    finally:
        _untracked_reads.reset(token)
