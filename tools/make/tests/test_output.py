import sys

import pytest

from tools.make import output


class Writes:
    """A stream that records each write."""

    def __init__(self) -> None:
        self.writes: list[str] = []

    def write(self, text: str) -> int:
        self.writes.append(text)
        return len(text)

    def flush(self) -> None:
        pass


def test_error_writes_its_block_at_once(monkeypatch: pytest.MonkeyPatch) -> None:
    # The contract tests run every scanner at once, so an error block written
    # line by line could take another thread's line into its middle.
    stream = Writes()
    monkeypatch.setattr(sys, "stderr", stream)
    output.error("zap fails its attack contract", "first problem\nsecond problem")
    assert stream.writes == [
        "error: zap fails its attack contract\n       first problem\n       second problem\n"
    ]
