"""Reading the test stack's compose override in tests."""

import itertools


def entry(doc: str, name: str) -> str:
    """The lines of the override's entry name, a service, network or volume,
    each ending in a newline."""
    lines = doc.split(f"\n  {name}:\n", 1)[1].splitlines(keepends=True)
    return "".join(itertools.takewhile(lambda line: line.startswith("    "), lines))
