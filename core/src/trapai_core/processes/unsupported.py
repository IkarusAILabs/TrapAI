"""Systems where TrapAI cannot inspect other programs yet, such as macOS."""

from __future__ import annotations

from collections.abc import Iterator

from ..models import ProcessRef

SUPPORTED = False


def pids() -> Iterator[int]:
    return iter(())


def inspect(pid: int) -> ProcessRef | None:
    return None


def ancestors(pid: int) -> tuple[ProcessRef, ...]:
    return ()


def is_mine(process: ProcessRef) -> bool:
    return False


def socket_is_mine(local_port: int, remote_port: int) -> bool | None:
    return None  # not looked up here


def socket_owners(local_port: int, remote_port: int) -> set[int]:
    return set()
