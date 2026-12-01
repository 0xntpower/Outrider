# HRP — High-Reliability Python Coding Standard v1.1

## What This Is

A set of rules for writing Python that runs unattended, handles money, or can't afford to fail silently. Trading systems, monitoring pipelines, autonomous agents — anything where a bug at 3am costs more than the time it takes to write careful code.

Assumes Python 3.11+. Enforced by `mypy --strict`, `pyright` (strict mode), `ruff` (28 rule families), and `pytest`.

### Severity

- **M** — Mandatory. Breaks the build. No exceptions without a written waiver.
- **R** — Required. Follow unless you have a documented reason not to.
- **REC** — Recommended. Good practice. Not enforced by tooling.

---

## 1. Type System

### 1.1 Annotate everything — M

Every function signature, every class attribute, every variable whose type isn't obvious. The goal is that a reader (or `mypy`) never has to guess.

```python
# Good
def compute_position_size(win_prob: float, entry_price: float) -> float:
    return (win_prob - entry_price) / (1.0 - entry_price)

# This tells you nothing about what it expects or returns
def compute_position_size(win_prob, entry_price):
    return (win_prob - entry_price) / (1.0 - entry_price)
```

**On `Any`:** Using `Any` is almost never the right answer. It disables type checking for everything it touches — any value flows in, any attribute access is allowed, and mypy goes silent. It's a hole in your type safety, and holes compound. If one function returns `Any`, every downstream consumer inherits that blindness.

`Any` is permitted *only* when all of these are true:

1. The value genuinely has no knowable type at that point (raw JSON parsing, dynamic ORM returns, third-party libraries with no stubs).
2. You have exhausted alternatives — `object`, `Union`, `TypeVar`, `Protocol`, `TypedDict`, `overload`, and `dict[str, X]` don't fit.
3. The `Any` is immediately narrowed via validation or `isinstance` checks within the same function or at the boundary.
4. Every use carries an inline comment: `# type: ignore[assignment]  # raw JSON, validated below`.

If you find yourself reaching for `Any` because "the types are complicated," that's a design signal — the data flow is unclear, and `Any` will make it worse, not better. Fix the types. If a third-party library forces `Any` on you, write a thin typed wrapper around it and contain the damage to one file.

In code review, every `Any` should be challenged. In automated compliance, use `disallow_any_unimported = true` and `warn_return_any = true` in mypy, and consider `disallow_any_explicit = true` for strict enforcement.

### 1.2 Strict mode, zero errors — M

The project passes `mypy --strict` with zero errors. Not "mostly passes." Zero.

```ini
[mypy]
strict = true
warn_unreachable = true
warn_return_any = true
disallow_any_unimported = true
disallow_any_expr = false
warn_unused_ignores = true
enable_error_code = truthy-bool,redundant-expr,unused-awaitable
```

**Pyright complement:** Run `pyright` in strict mode alongside mypy. Pyright achieves 98% typing-spec conformance versus mypy's 58% and catches generic, protocol, and overload bugs mypy misses — particularly around `dict[Unknown, Unknown]` narrowing from JSON/`Any` boundaries. Both must pass; one does not exempt the other.

**On `type: ignore`:** This annotation is a scalpel, not a bulldozer. It suppresses a specific mypy error on a specific line — and that's exactly how it should be used. Every `type: ignore` must include the specific error code being suppressed (`type: ignore[assignment]`, not bare `type: ignore`) and a comment explaining *why* the suppression is necessary, not just restating that it's suppressed.

If you find yourself adding `type: ignore` to more than 2–3 lines in a single file, stop. You're not fixing type errors, you're hiding them. The right response is to fix the types — add a `Protocol`, write an overload, narrow with `isinstance`, or refactor the interface. `type: ignore` exists for genuine mypy limitations and third-party library gaps, not for making red squiggles disappear.

In code review, `type: ignore` gets the same scrutiny as `Any`. Every one is a question: "Why can't this be typed correctly?"

### 1.3 Narrow types over broad ones — R

`Sequence` when length matters, not `Iterable`. `Mapping` in read-only signatures, not `dict`. `int` when the value is always integral. `Decimal` when floating-point drift could accumulate to real money.

```python
# Caller knows this has length and supports indexing
def analyze_window(samples: Sequence[float]) -> float: ...

# Iterable has no len(), might be exhausted after one pass
def analyze_window(samples: Iterable[float]) -> float: ...
```

### 1.4 Distinguish domain values at the type level — R

This prevents the class of bug where you swap two `float` arguments and nothing catches it until production. If two concepts share a primitive type but mean different things, make them different types.

```python
from typing import NewType

Probability = NewType("Probability", float)    # [0.0, 1.0]
Price = NewType("Price", float)
DeltaPercent = NewType("DeltaPercent", float)   # 0.10 means 0.10%
Milliseconds = NewType("Milliseconds", int)

def expected_value(prob: Probability, price: Price) -> float:
    return (prob - price) / (1.0 - price)
```

### 1.5 Banned type patterns — M

| Pattern | Why it's banned | Use instead |
|---|---|---|
| `dict` as a data carrier between functions | No schema, silent `KeyError` | `dataclass`, `TypedDict`, `NamedTuple` |
| `tuple` with 4+ elements | Positional indexing is a bug magnet | `NamedTuple` or `dataclass` |
| `Optional[X]` returns without documenting the `None` case | Callers will forget | Document it or raise instead |
| `Union` with 4+ members | Can't exhaustively match | Polymorphism or tagged unions |
| `cast()` | Hides real type errors | Narrow with `isinstance` |

---

## 2. Error Handling

### 2.1 No bare `except`, no lazy `except Exception` — M

Name the exception. Always. `except:` catches `KeyboardInterrupt`, `SystemExit`, and `GeneratorExit`, which means Ctrl+C doesn't work and your process can't be killed cleanly.

`except Exception` is almost as bad — it's the lazy version of the same mistake. It catches every stdlib error indiscriminately: `TypeError` from your own bugs, `ValueError` from bad logic, `FileNotFoundError` from missing config. These are different failure modes requiring different responses, and catching them all in one bucket means none of them get handled correctly.

Name the actual exceptions that the code in the `try` block can raise. If you're calling `aiohttp`, catch `aiohttp.ClientError` and `asyncio.TimeoutError`. If you're parsing JSON, catch `json.JSONDecodeError`. If you genuinely don't know what a third-party library raises, that's a documentation problem — read the source, then name the exceptions.

```python
# This catches what you mean to catch
try:
    response = await session.get(url)
except (aiohttp.ClientError, asyncio.TimeoutError) as e:
    logger.error("Request failed: %s", e)
    raise

# This catches everything, including the user trying to stop the program
try:
    response = await session.get(url)
except:
    pass
```

### 2.2 No silent swallowing — M

Every `except` block does at least one of: re-raise, log at WARNING or above with context (see §2.6), increment a metric, or return a documented sentinel. `except SomeError: pass` is always wrong. `logger.warning("an error occurred")` with no context is almost as wrong — it satisfies the letter of this rule while violating the spirit.

**Do not wrap function bodies in try/except as a safety blanket.** A function should only catch exceptions it knows how to handle. If you don't have a specific recovery strategy for a specific exception, let it propagate. Catching and logging at every level produces five log entries for one failure and obscures the actual origin.

### 2.3 Project exception hierarchy — R

One base exception for the project. Everything custom inherits from it. This lets callers catch "all our errors" without catching stdlib errors.

```python
class AppError(Exception):
    """Base for all application errors."""

class ValidationError(AppError): ...
class ExecutionError(AppError): ...
class DataQualityError(AppError): ...
```

### 2.4 Validate at the boundary, trust inside — M

The moment data enters your system — from the network, a file, config, IPC — validate it. After that, internal code can assume validity and use `assert` for invariant checks.

This is the single most important error handling rule. Most production bugs come from trusting external data.

```python
# At the boundary: paranoid
def parse_snapshot(raw: dict[str, Any]) -> MarketSnapshot:
    if "price" not in raw:
        raise ValidationError("Missing 'price' in snapshot")
    price = float(raw["price"])
    if not (0.0 < price < MAX_PRICE):
        raise ValidationError(f"price out of range: {price}")
    return MarketSnapshot(price=price, ...)

# Inside: trust the types
def _compute_spread(snap: MarketSnapshot) -> float:
    assert snap.price > 0  # invariant, not input validation
    return snap.ask - snap.bid
```

### 2.5 `assert` is for invariants, not control flow — M

`python -O` strips assertions. If your program breaks in optimized mode, you used `assert` wrong.

### 2.6 Log with context — R

When something fails, the log entry should answer: what were we doing, with what inputs, and what went wrong?

```python
# Useful at 3am
except ExecutionError as e:
    logger.exception(
        "Operation failed: action=%s input_id=%s amount=%.2f",
        action, input_id, amount,
    )

# Useless at 3am
except ExecutionError:
    logger.error("Operation failed")
```

---

## 3. Data Structures

### 3.1 Structured types for structured data — M

Anything crossing a function boundary with more than 2 fields must be a `dataclass`, `NamedTuple`, or Pydantic `BaseModel`. Not a dict. Not a tuple.

### 3.2 `frozen=True` by default — R

Start frozen. Unfreeze only when you specifically need mutation and have documented why. Frozen objects can't be corrupted by accident, and they're safe to share across threads.

```python
@dataclass(frozen=True, slots=True)
class EvaluationResult:
    rule_id: int
    category: Literal["pass", "fail", "skip"]
    score: float
    triggered: bool
```

### 3.3 `__slots__` on hot paths — R

If a class gets instantiated thousands of times per second or lives in a large collection, use `slots=True`. It cuts memory 40-60% and speeds up attribute access. This is one of the few Python performance wins that's always worth it.

### 3.4 `tuple` for immutable sequences — REC

If you build a sequence once and never modify it, make it a `tuple`. It signals intent and prevents accidental mutation.

### 3.5 No mutable default arguments — M

This one bites everyone exactly once. Then they add it to their standard.

```python
# Correct
def process(items: list[str] | None = None) -> None:
    items = items if items is not None else []

# Shared mutable state across every call to this function
def process(items: list[str] = []) -> None: ...
```

---

## 4. Concurrency and Async

### 4.1 Async for I/O — R

Network, database, file operations in long-running services: all async. A blocking call in an async context stalls the entire event loop.

### 4.2 Never block the event loop — M

If a library only has sync APIs, wrap it: `loop.run_in_executor(None, sync_func)`. Document why the blocking call exists.

### 4.3 Await everything awaitable — M

Forgetting `await` on a coroutine is silent. The function just doesn't execute. Enable mypy's `unused-awaitable` error code — this single check has prevented more production bugs than any other in my experience.

### 4.4 Structured concurrency with `TaskGroup` — R

`asyncio.TaskGroup` (3.11+) ensures all child tasks are awaited and exceptions propagate. Bare `create_task` spawns orphans that can crash silently.

```python
# All tasks are managed, exceptions propagate
async with asyncio.TaskGroup() as tg:
    tg.create_task(monitor_feed_a(ctx))
    tg.create_task(monitor_feed_b(ctx))
    tg.create_task(heartbeat(ctx))

# Orphaned tasks, silent exception loss
asyncio.create_task(monitor_feed_a(ctx))
asyncio.create_task(monitor_feed_b(ctx))
```

### 4.5 Timeouts on every external call — M

No exceptions. Every network request, every IPC call, every database query gets a timeout. A hanging call in production is worse than a failed one — at least failures are visible.

```python
async with asyncio.timeout(5.0):
    response = await session.get(url)
```

### 4.6 Lock shared mutable state — M

Multiple coroutines touching the same mutable data? `asyncio.Lock`. Document what each lock protects.

### 4.7 Thread boundaries — M

`asyncio.Lock` is not thread-safe. If you're mixing threads (via `run_in_executor`), use `threading.Lock` or `queue.Queue` at the boundary. Getting this wrong produces bugs that only manifest under load.

---

## 5. Performance

### 5.1 Profile first — R

No optimization without profiling data. Use `cProfile`, `py-spy`, or `scalene`. Guessing at bottlenecks is wrong more often than right.

### 5.2 Prefer C-level operations — REC

```python
# This runs in C
total = sum(item.value for item in items)

# This runs in Python, one iteration at a time
total = 0.0
for item in items:
    total += item.value
```

### 5.3 Generators for single-pass data — REC

Don't materialize a list just to iterate it once.

```python
valid = (t for t in records if t.is_valid)      # lazy
valid = [t for t in records if t.is_valid]       # materializes everything
```

Use a list when you need `len()`, indexing, or multiple passes.

### 5.4 Local aliases in tight loops — REC

Attribute lookups have real cost in Python. In hot loops, pull the method into a local.

```python
append = result.append
for item in large_collection:
    append(transform(item))
```

Not worth doing in code that runs a few times. Worth doing in code that runs millions of times.

### 5.5 Right data structure for the access pattern — R

| Pattern | Structure |
|---|---|
| Membership tests | `set` / `frozenset` |
| Ordered unique keys | `dict` (3.7+ insertion order) |
| Priority queue | `heapq` |
| appendleft / popleft | `collections.deque` |
| Counting | `collections.Counter` |
| Numeric arrays | `numpy.ndarray` / `array.array` |

### 5.6 Minimize allocations in hot loops — R

No temporary dicts, lists, or string concatenations inside loops that run more than ~10k times per second. Pre-allocate or reuse.

### 5.7 Don't fight the GIL — R

CPU-bound work in threads is pointless in CPython. Use `multiprocessing`, C extensions, or a separate process. Threads are for I/O.

---

## 6. Resource Management

### 6.1 Context managers for everything — M

Files, connections, locks, temp directories: `with` / `async with`. If the resource has a `close()`, it belongs in a context manager. Manual `close()` in mainline code is banned.

```python
# Resource is always released, even on exception
async with aiohttp.ClientSession() as session:
    async with session.get(url) as response:
        data = await response.json()

# Leaked session if anything throws
session = aiohttp.ClientSession()
response = await session.get(url)
```

### 6.2 Custom resources get `__enter__` / `__exit__` — R

If your class holds a socket, subprocess, file handle, or temp directory, make it a context manager.

### 6.3 Graceful shutdown — R

Long-running services register handlers for `SIGTERM` and `SIGINT`. Cleanup has a timeout — hanging on shutdown is a production headache.

```python
async def shutdown(sig: signal.Signals) -> None:
    logger.info("Received %s, shutting down", sig.name)
    shutdown_event.set()
    await asyncio.wait_for(cleanup(), timeout=10.0)
```

---

## 7. Logging and Observability

### 7.1 Structured logging with `%s` — M

Use `logging` with `%s` placeholders, not f-strings. Log aggregators group by template string — f-strings make every message unique.

```python
# Groupable by template
logger.info("Operation complete: action=%s target=%s elapsed=%.2f", action, target, elapsed)

# Every log line is unique — impossible to aggregate
logger.info(f"Operation complete: action={action} target={target} elapsed={elapsed}")
```

### 7.2 Correct log levels — M

| Level | When |
|---|---|
| `DEBUG` | Diagnostic detail, off in production |
| `INFO` | Normal operations: startup, shutdown, successful work |
| `WARNING` | Recoverable surprises: retries, fallbacks, unusual values |
| `ERROR` | Failures with material impact, needs human attention |
| `CRITICAL` | System down, data corruption, immediate response needed |

The most common mistake is logging recoverable events as `ERROR`. If the system handles it automatically, it's a `WARNING`.

### 7.3 Never log secrets — M

API keys, tokens, passwords: redacted before logging. Use a logging filter. This is not optional.

### 7.4 Correlation IDs — R

Any operation spanning multiple components carries an ID logged at every step. When something breaks across a service boundary, this is how you trace it.

---

## 8. Testing

### 8.1 Coverage floors — M

≥ 90% line coverage on core logic. ≥ 80% branch coverage. These are minimums, not targets.

### 8.2 Test behavior, not implementation — R

If refactoring without changing behavior breaks your tests, the tests are wrong.

### 8.3 Property-based tests for math — R

Financial formulas, statistical functions, and pure functions with mathematical properties get `hypothesis` tests. These find edge cases that hand-written tests miss.

```python
from hypothesis import given, assume, strategies as st

@given(p=st.floats(min_value=0.01, max_value=0.99),
       cost=st.floats(min_value=0.01, max_value=0.99))
def test_expected_value_bounded(p: float, cost: float) -> None:
    assume(cost < 0.99)
    ev = expected_value(p, cost)
    assert ev <= 1.0
    if abs(p - cost) < 1e-10:
        assert abs(ev) < 1e-6
```

### 8.4 Test failure modes — R

Every function that can raise must have a test that verifies: correct exception type, useful message, no corrupted state left behind.

### 8.5 Deterministic time — M

No `time.time()` or `datetime.now()` in tests. Inject a clock or use `freezegun` / `time-machine`. Flaky tests erode trust in the entire suite.

### 8.6 Layered test organization — R

Unit tests: no I/O, milliseconds. Integration tests: real services, marked `@pytest.mark.integration`. End-to-end tests: full system. Keep them separate.

---

## 9. Configuration

### 9.1 Typed config models — M

All configuration loads into a Pydantic `BaseSettings` (or equivalent typed model) at startup. This gives you validation, environment variable support, and a single source of truth.

```python
from pydantic_settings import BaseSettings

class AppConfig(BaseSettings):
    max_concurrent_tasks: int = 10
    request_timeout_s: float = 5.0
    retry_limit: int = 3
    ipc_port: int = 9100
    api_secret: str  # no default — must be provided

    model_config = {"env_prefix": "APP_"}
```

### 9.2 Fail fast on bad config — M

Validate at startup, before any work begins. If config is invalid, exit immediately with a clear message listing every bad field. Don't discover invalid config at 2am when the code path finally executes.

### 9.3 No secrets in source — M

Environment variables, secrets manager, or encrypted config files. `.env` in `.gitignore`. This is not negotiable.

### 9.4 Log resolved config at startup — R

Log the full effective configuration, secrets masked, at process start. This makes deployment debugging trivial.

---

## 10. Code Organization

### 10.1 Major components get their own files — REC

Decision engines, execution managers, risk controllers: one file each. Small helpers can share.

### 10.2 No circular imports — M

Circular imports mean your dependency graph is wrong. Break cycles with a shared `types.py` or `TYPE_CHECKING` blocks.

```python
from __future__ import annotations
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .engine import DecisionEngine
```

### 10.3 Dependency injection — R

Components receive dependencies through constructors. No module-level singletons. This makes testing possible and data flow visible.

```python
# Dependencies are explicit
class ExecutionManager:
    def __init__(self, client: APIClient, risk: RiskController) -> None:
        self._client = client
        self._risk = risk

# Where does this come from? Who controls its lifetime?
class ExecutionManager:
    def __init__(self) -> None:
        self._client = get_global_client()
```

### 10.4 Short functions — R

Under 40 lines preferred. Over 60 requires review. One function, one job.

### 10.5 No wildcard imports — M

`from module import *` is banned. Every imported name is explicit.

---

## 11. Security

### 11.1 Validate all external input — M

Network, files, environment variables, IPC: validated for type, range, and format before use. See also rule 2.4.

### 11.2 `secrets` for crypto randomness — M

`random` is a PRNG. It's not for tokens, nonces, or session keys. Use `secrets.token_hex()`, `secrets.token_urlsafe()`.

### 11.3 Constant-time secret comparison — M

```python
import secrets
if not secrets.compare_digest(received_token, expected_token):
    raise AuthenticationError("Invalid token")
```

Timing attacks are real and exploitable. `==` leaks information about which byte differed first.

### 11.4 Pin dependencies with hashes — R

`requirements.txt` uses `==` pins and `--hash` verification. `pip-compile --generate-hashes`. Supply chain attacks are not theoretical.

### 11.5 Security scanning in CI — M

`bandit` and `pip-audit` on every commit. Known-vulnerable dependencies updated within 48 hours.

---

## 12. Numeric Precision

### 12.1 Never compare floats with `==` — R

IEEE 754 doubles have ~15 significant digits. Use tolerance.

```python
if abs(a - b) < 1e-9: ...    # correct
if a == b: ...                 # wrong
```

### 12.2 `Decimal` for money — R

When floating-point drift could compound to material amounts, use `Decimal`. Document the precision requirement.

### 12.3 Document percentage conventions — M

Is `0.10` "0.10%" or "10%"? This ambiguity has caused real financial disasters. Use `NewType` or naming conventions (`_pct`, `_fraction`, `_bps`) and document the convention once at the project level.

---

## 13. Tooling

### 13.1 Required tools — M

| Tool | Purpose | Enforcement |
|---|---|---|
| `mypy --strict` | Static typing (primary) | CI, zero errors |
| `pyright` (strict) | Static typing (complementary, 98% spec) | CI, zero errors |
| `ruff` | Lint + format (28 rule families) | CI, zero warnings |
| `vulture` | Dead code detection | CI, advisory |
| `bandit` | Security | CI |
| `pip-audit` | Dependency CVEs | CI |
| `pytest` | Tests | CI, coverage thresholds |
| `hypothesis` | Property testing | Required for math |
| `pre-commit` | Local enforcement | All contributors |

### 13.2 Ruff config — M

```toml
[tool.ruff]
target-version = "py311"
line-length = 100

[tool.ruff.lint]
select = [
    "E", "W",       # pycodestyle
    "F",             # pyflakes
    "I",             # isort
    "N",             # pep8-naming
    "UP",            # pyupgrade
    "B",             # flake8-bugbear
    "A",             # flake8-builtins
    "C4",            # flake8-comprehensions
    "SIM",           # flake8-simplify
    "TCH",           # flake8-type-checking
    "RUF",           # ruff-specific
    "S",             # bandit (via ruff)
    "PT",            # flake8-pytest-style
    "RET",           # flake8-return
    "ARG",           # flake8-unused-arguments
    "ERA",           # eradicate
    "PL",            # pylint subset
    "PERF",          # perflint
    "FURB",          # refurb
    "LOG",           # flake8-logging
    "ASYNC",         # flake8-async
    "DTZ",           # flake8-datetimez (no naive datetime.now())
    "EM",            # flake8-errmsg (avoid string duplication in exceptions)
    "G",             # flake8-logging-format (%s not f-strings in logging)
    "ISC",           # flake8-implicit-str-concat
    "PIE",           # flake8-pie (unnecessary pass, no-op expressions)
    "TRY",           # tryceratops (try/except anti-patterns)
]

[tool.ruff.lint.per-file-ignores]
"tests/**" = ["S101"]
```

### 13.3 Pyright config — M

```toml
[tool.pyright]
pythonVersion = "3.11"
typeCheckingMode = "strict"
```

Pyright runs alongside mypy as a complementary type checker. Its aggressive inference catches bugs in code that mypy's looser checking accepts — particularly around generic types, protocols, and `Any` propagation from untyped libraries. Both type checkers must pass with zero errors.

---

## 14. Documentation

### 14.1 Docstrings on all public APIs — M

One-line summary. Parameters with types and valid ranges. Return value. Exceptions.

A docstring must add information that the signature alone does not convey. "Args: samples: The samples" is not a docstring — it's a mirror of the signature that wastes vertical space and helps nobody. If a parameter is named `samples`, the docstring should tell you what kind of samples (ordered? deduplicated?), what constraints they must satisfy (minimum length? valid range?), and what happens if those constraints are violated.

If you can delete the docstring and lose zero information, the docstring is wrong.

```python
def evaluate_rule(
    samples: Sequence[Sample],
    min_threshold: float,
    max_deviation: float,
) -> EvaluationResult:
    """Evaluate a sample window against threshold and deviation limits.

    Args:
        samples: Ordered data points within the observation window.
            Must contain at least 2 elements.
        min_threshold: Minimum required magnitude (e.g. 0.10 = 0.10%).
        max_deviation: Maximum allowed deviation (e.g. 0.050 = 0.050%).

    Returns:
        EvaluationResult with triggered=True if all criteria are met.

    Raises:
        ValidationError: If samples is empty or contains invalid values.
    """
```

### 14.2 Comment the "why" — R

Non-obvious algorithms, bug workarounds, and performance trade-offs get inline comments explaining reasoning. The code already shows *what*; the comment explains *why*.

```python
# Welford's online algorithm — numerically stable single-pass variance.
# Naive two-pass variance suffers catastrophic cancellation when values
# are large with small relative deltas (common in financial price data).
count += 1
delta = new_value - mean
mean += delta / count
delta2 = new_value - mean
m2 += delta * delta2
```

### 14.3 `DECISIONS.md` — REC

Record architectural decisions and rejected alternatives. Prevents the team from re-arguing settled questions six months later.

---

## Appendix A: Banned Patterns

| Pattern | Sev. | Use Instead |
|---|---|---|
| `except:` (bare) | M | `except SpecificError:` |
| `except E: pass` | M | Log, re-raise, or handle |
| `from module import *` | M | Named imports |
| `def f(x=[]):` | M | `def f(x: list[T] \| None = None):` |
| `type: ignore` without comment | M | `type: ignore[code]  # reason` (see §1.2 note) |
| `isinstance` chains > 3 | R | Polymorphism or `match` |
| `global` | R | Injection or class state |
| `eval()` / `exec()` | M | Never in production |
| `pickle.loads()` on untrusted data | M | `json` or protobuf |
| `os.system()` / `shell=True` | M | `subprocess.run([...])` |
| `time.sleep()` in async | M | `await asyncio.sleep()` |
| Magic numbers | R | Named constants |
| String concat in loops | R | `"".join()` or `StringIO` |
| `datetime.now()` no timezone | M | `datetime.now(tz=timezone.utc)` |
| `random` for security | M | `secrets` module |

## Appendix B: File Template

```python
"""One-line module summary.

Extended description if needed.
"""
from __future__ import annotations

import logging
import stdlib_module
from typing import TYPE_CHECKING

import third_party_module

from project.module import ProjectClass

if TYPE_CHECKING:
    from project.other import OtherClass

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class MyData:
    """What this represents."""
    field_a: int
    field_b: str


def public_function(arg: MyData) -> str:
    """What this does, with args/returns/raises."""
    ...
```

## Appendix C: Pre-Merge Checklist

1. `mypy --strict` — zero errors
2. `pyright` (strict mode) — zero errors
3. `ruff check .` — zero warnings
4. `ruff format --check .` — no changes
5. `bandit -r src/` — zero high-severity
6. `pip-audit` — zero known CVEs
7. `pytest --cov --cov-fail-under=90` — passes
8. New public functions have docstrings
9. No `TODO`/`FIXME` without a linked issue number
10. No unexplained `type: ignore` or `# noqa`
11. `DECISIONS.md` updated if architecture changed

## Appendix D: Incremental Adoption

For existing codebases — adopt in this order, each phase standalone-valuable:

**Weeks 1–2:** Enable `ruff` with the full rule set. Fix warnings. Add `pre-commit`.

**Weeks 3–4:** Annotate all public APIs. Enable `mypy` non-strict. Fix errors.

**Weeks 5–6:** Enable `mypy --strict`. Introduce `NewType` wrappers for core domain values.

**Weeks 7–8:** Add `bandit` and `pip-audit` to CI. Pin dependencies with hashes.

**Ongoing:** Retrofit `hypothesis` tests. Add structured logging. Convert dicts to dataclasses at module boundaries.

Partial adoption beats no adoption.
