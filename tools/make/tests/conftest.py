import pytest

# In a linked worktree the build container exports GIT_DIR and GIT_WORK_TREE,
# which outrank `git -C`, so a test that builds a scratch repository would
# otherwise act on the real one.
_GIT_VARS = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR")


@pytest.fixture(autouse=True)
def _no_git_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _GIT_VARS:
        monkeypatch.delenv(name, raising=False)
