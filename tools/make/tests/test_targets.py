from tools.make import targets


def test_resolve_all_returns_every_target_in_order() -> None:
    resolved = targets.resolve("all")
    assert resolved is not None
    assert [t.name for t in resolved] == ["repo", "server", "web", "buildtools"]


def test_resolve_one_name_returns_that_target_alone() -> None:
    assert targets.resolve("server") == (targets.Target("server", "go", "src/server"),)


def test_resolve_unknown_is_none() -> None:
    assert targets.resolve("frontend") is None
