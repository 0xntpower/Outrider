# HRG — High-Reliability Go Coding Standard v1.1

## What This Is

A set of rules for writing Go that runs unattended, holds state, moves money, or sits on a security boundary — orchestrators, daemons, schedulers, agents, API servers, anything where a bug at 3am corrupts state or leaks money faster than anyone can respond. It is the Go member of the same family as HRP (Python), HRA (architecture) and HRW (web UI): same severity model, same "can't fail silently" philosophy, same insistence that the *why* lives next to the code.

Assumes Go 1.22+. Enforced by `gofmt`/`gofumpt`, `go vet`, `golangci-lint` (38+ linters), `go test -race`, `govulncheck`, `nilaway`, and code review.

**HRG layers on top of the idiom, it does not replace it.** Go already settles — mechanically, via `gofmt` and `go vet` — the formatting, brace, and import debates that other languages' standards spend whole sections on. Do not re-fight them. Treat [Effective Go](https://go.dev/doc/effective_go), [Go Code Review Comments](https://go.dev/wiki/CodeReviewComments), and the [Google Go Style Guide](https://google.github.io/styleguide/go/) as the baseline for *readability and idiom*. HRG adds the layer none of them cover: *reliability, state integrity, and concurrency safety under failure*. Where HRG is silent, the baseline wins. Where HRG speaks, it is because production taught it to.

### Severity

- **M** — Mandatory. Breaks the build. No exceptions without a written waiver.
- **R** — Required. Follow unless you have a documented reason not to.
- **REC** — Recommended. Good practice. Not mechanically enforced.

### The one idea behind all of it

Go makes failure *easy to ignore*: an unchecked error is one `_` away, a leaked goroutine is one `go` away, a torn state machine is one missing `WHERE status =` away, and the program keeps running while the invariant is already broken. Every rule here exists to make the failure *loud* instead of *silent* — to convert "kept running, quietly wrong" into "stopped, or visibly handled."

---

## 1. Naming

Go's naming rules are largely settled; these are the ones that carry reliability or readability weight.

### 1.1 Go case, never snake_case — M

`MixedCaps`/`mixedCaps`. Exported = capitalized, unexported = lowercase. Underscores appear only in `_test.go` test names and generated code. Enforced by `revive`/`golint` naming.

### 1.2 Exported identifiers carry godoc that starts with the name — M

```go
// ParseConfig reads a TOML config and validates every field.
// It returns a *ConfigError naming all invalid fields at once.
func ParseConfig(r io.Reader) (Config, error)
```

The comment must add information the signature does not: constraints, invariants, error conditions, ownership. A comment that restates the signature is noise (see §18).

### 1.3 Packages: short, lowercase, singular, no stutter — R

`store`, not `stores`, `storeUtils`, or `store_pkg`. The package name is part of every call site: `chunk.Reader`, not `chunk.ChunkReader`. Avoid `util`, `common`, `helpers`, `base` — they become dumping grounds with no cohesion and circular-import pressure. Name a package for what it *provides*, not what it *is*.

### 1.4 Error sentinels are `ErrXxx`; error types are `XxxError` — R

```go
var ErrNotFound = errors.New("widget: not found")   // sentinel value

type ValidationError struct{ Field, Reason string } // rich type
func (e *ValidationError) Error() string { ... }
```

### 1.5 Receivers: short, consistent, and consistent about pointers — R

One or two letters, the same name on every method of a type. Don't mix value and pointer receivers on the same type — pick one (pointer if any method mutates or the struct is large). Mixing breaks the method set in ways that bite at interface-satisfaction time.

### 1.6 Acronyms keep one case — R

`userID`, `ServeHTTP`, `parseURL` — not `userId`, `ServeHttp`, `parseUrl`. `ID`, `URL`, `HTTP`, `API`, `DB` are units.

---

## 2. Project & Package Organization

### 2.1 No circular dependencies — M

Go forbids import cycles at compile time, so this is enforced for free — but the *pressure* toward a cycle is a design smell. Break it by moving shared types to a leaf package, defining the interface at the consumer, or splitting the over-large package. Never break it with a back-channel global or an `interface{}` hand-off.

### 2.2 Define interfaces where they are consumed, not where they are implemented — R

The consumer declares the small interface it needs; the producer returns a concrete type. "Accept interfaces, return structs." This keeps interfaces minimal, makes test doubles trivial, and stops a producer package from dictating an abstraction nobody downstream wanted.

```go
// in the consumer
type sampleStore interface {
    Get(ctx context.Context, key string) ([]byte, error)
}
```

### 2.3 Hide internals behind `internal/` — R

Anything not part of a deliberate public API lives under `internal/`. The compiler enforces the boundary. A package's exported surface is a contract; keep it as small as the job allows.

### 2.4 One responsibility per package; major components get their own file — REC

A package does one thing. Within it, a substantial type (a scheduler, a dispatcher, a pool) gets its own file named for it. Small helpers can share a file.

---

## 3. Types & Type Safety

### 3.1 Distinguish domain values at the type level — R

The Go analogue of HRP's `NewType`. If two concepts share an underlying primitive but mean different things, make them distinct types so the compiler catches a swap.

```go
type OrgID string
type TaskID int64
type Cents int64        // never a bare int for money
type Milliseconds int64

func Charge(org OrgID, amount Cents) error   // can't pass a TaskID or a raw int by mistake
```

### 3.2 `any`/`interface{}` is a last resort — R

`any` is Go's `Any`: it disables the type system for everything it touches, and the blindness propagates to every consumer. Permitted only at genuine dynamic boundaries (raw JSON, reflection, a no-stubs dependency), and then narrowed immediately with a comma-ok assertion or `encoding/json` into a typed struct. If you reach for `any` because "the types are complicated," that's a design signal — fix the types. Prefer **generics** over `any` when the goal is reuse across known types (see §15).

### 3.3 Type assertions use the comma-ok form — R

```go
v, ok := x.(Foo)   // ok
if !ok { ... }
v := x.(Foo)        // panics on mismatch — banned outside code that documents why a panic is correct
```

### 3.4 Enums are typed constants starting at one — R

A bare `iota` enum makes the zero value a *valid* member, so an uninitialized field is indistinguishable from a real state — a silent-corruption magnet. Start meaningful enums at 1 and reserve 0 for "unset," or make the zero value explicitly the safe default and document it. Use `go:generate stringer` for readable logs, and keep `switch` over an enum exhaustive (the `exhaustive` linter).

```go
type State int
const (
    StateUnknown State = iota // 0 = not set; never a real state
    StateQueued
    StateRunning
    StateDone
)
```

### 3.5 Make the zero value useful, or make it unusable — R

Either a freshly-declared struct works correctly (`sync.Mutex`, `bytes.Buffer`), or construction is forced through a `New` constructor that establishes invariants. A half-valid zero value — some fields ready, some nil-and-will-panic — is the worst of both.

### 3.6 Explicit struct tags on everything marshaled — R

Every field of a type that crosses a serialization boundary (JSON, DB, protobuf) gets an explicit tag. Relying on the default field name couples your wire format to your Go identifier and breaks silently on a rename.

### 3.7 Avoid 4+ return values and boolean parameters — R

Four positional results, or a call like `Fetch(id, true, false)`, are read-at-your-peril. Return a small result struct; replace bare bools with a typed flag or functional options (§15.3 / Uber's options pattern).

---

## 4. Errors

This is the spine of the standard. Most production incidents in Go are an error that was created correctly and then dropped, swallowed, or clobbered.

### 4.1 Check every error — M

Every returned `error` is inspected. `errcheck` (with blank-identifier checking on) enforces it. Discarding with `_ =` is permitted **only** for a call that genuinely cannot fail in a way you could act on (e.g. `fmt.Fprintf` to a `bytes.Buffer`), and then it carries a comment saying so.

```go
n, err := w.Write(buf)
if err != nil { return fmt.Errorf("write frame: %w", err) }

_, _ = pool.Exec(ctx, `update ...`)   // BANNED on a state-critical write — see §8.3
```

### 4.2 No silent swallowing — M

Every error is, at minimum: returned (wrapped), or handled with a real recovery, or logged at WARN+ *with context* and a metric. `if err != nil { return }` that drops the error, `catch-all`-style `if err != nil { log.Println(err) }` with no context, and "log it and continue as if nothing happened" are all violations. Handle an error **once**: either handle it here, or wrap-and-return it — never both (double logging turns one failure into five log lines and hides the origin).

### 4.3 Wrap with `%w` and context; unwrap with `Is`/`As` — M

Add what *you* know at each boundary (the operation, the key) and preserve the chain with `%w`. Callers match with `errors.Is`/`errors.As`, never `==` on a wrapped error or a string compare on `err.Error()`. The `errorlint` linter enforces this.

```go
if err := store.Get(ctx, id); err != nil {
    return fmt.Errorf("load submission %s: %w", id, err)
}
...
if errors.Is(err, ErrNotFound) { ... }
```

Do not wrap when you are deliberately hiding an internal error from a public API boundary — there, translate to a sentinel/typed error of your own (so internals don't leak into the contract), and document it.

### 4.4 Choose the error mechanism deliberately — R

| Caller needs to match? | Error is… | Use |
|---|---|---|
| No | static | `errors.New("…")` (package-level or inline) |
| No | dynamic | `fmt.Errorf("…: %w", err)` |
| Yes | static | exported sentinel `var ErrX = errors.New("…")` |
| Yes | dynamic / structured | exported error **type** with fields + `errors.As` |

### 4.5 Validate at the boundary, trust inside — M

Every value entering the process — request body, query param, config, file, RPC, queue message — is validated for type, range, and shape at the edge. After that, internal code trusts its types and uses `panic`-on-invariant-violation sparingly (§5.3). This single rule prevents most "garbage propagated three layers deep" bugs.

### 4.6 Deferred `Close` errors matter on writers — R

A failed `Close` on a file/connection you *wrote* to can mean lost data (unflushed buffer). Capture it:

```go
func write(path string, b []byte) (err error) {
    f, err := os.Create(path)
    if err != nil { return err }
    defer func() {
        if cerr := f.Close(); cerr != nil && err == nil {
            err = fmt.Errorf("close %s: %w", path, cerr)
        }
    }()
    _, err = f.Write(b)
    return err
}
```

For read-only handles, `defer f.Close()` (discarding the error) is fine.

---

## 5. Control Flow & Panics

### 5.1 Happy path stays left-aligned — R

Return early on errors and edge cases; don't nest the success path inside `else` blocks. The last line of a function is the normal outcome.

### 5.2 Production code does not panic for ordinary errors — M

A panic is for a violated invariant that means the program's assumptions are already broken — not for a missing file, a bad request, or a failed RPC. Those return `error`. A library must never panic across its API boundary for an expected condition.

### 5.3 `panic` is for impossible states; `recover` only at boundaries — R

Use `panic` for "this can never happen unless the code is wrong" (a `default:` in a switch that has covered every enum, a corrupted internal invariant). `recover` lives only in a deferred function at a goroutine's entry point or a request boundary, where it converts the panic into a logged error + failed request/task instead of a crashed process.

### 5.4 `os.Exit` only in `main`, once — R

`os.Exit` skips deferred cleanup. Everything else returns an error up to `main`, which decides the exit code. `log.Fatal` (which calls `os.Exit`) is `main`-only for the same reason.

---

## 6. Concurrency

Go's headline feature is also its sharpest edge. Every goroutine is a potential leak, every shared variable a potential race, every channel a potential deadlock.

**Prefer not to share — the best lock is no lock.** Reach for coordination in this order, and treat a process-wide mutex as the last resort, not the default:

1. **Don't share mutable state** — use immutability, single ownership, or message-passing. (The Go proverb: *don't communicate by sharing memory; share memory by communicating.*)
2. **For state shared across processes, the datastore is the coordination layer.** Use DB-level concurrency control — `SELECT … FOR UPDATE SKIP LOCKED`, advisory locks, status-guarded CAS, upserts (§7) — never an in-process lock to serialize what the database already serializes.
3. **Atomics** (the typed values in `sync/atomic`) for process-local flags and counters on hot paths.
4. **A `sync.Mutex`** only for genuinely process-local structured state — a cache, a registry, a buffer — held briefly (§6.7).

This is not a relaxation of safety. A deliberate, reviewed lock-free design built on atomics and DB-level primitives is *more* concurrent **and** *more* reliable than a coarse mutex — it is the preferred high-reliability path, not a tolerated exception.

### 6.1 Every goroutine has an owner and a stop condition — M

No fire-and-forget. Before you write `go`, answer: who waits for it, and how does it stop? A goroutine must end when its work is done *or* when it is told to stop via context cancellation / a done channel. Goroutines in `init()` are banned. Leaked goroutines are confirmed in tests with `go.uber.org/goleak`.

### 6.2 Every `go` is panic-guarded — M

A panic in a bare goroutine crashes the whole process — no `recover` up the stack can catch it. Route every goroutine through a helper that recovers, logs, and (where relevant) signals failure:

```go
// safeGo runs fn in a goroutine that converts a panic into a logged error
// instead of a process crash.
func safeGo(log *slog.Logger, name string, fn func()) {
    go func() {
        defer func() {
            if r := recover(); r != nil {
                log.Error("goroutine panic", "name", name, "panic", r, "stack", string(debug.Stack()))
            }
        }()
        fn()
    }()
}
```

Bare `go someFunc()` in long-running code is banned.

### 6.3 `context.Context` is the cancellation spine — M

`ctx` is the first parameter of any function that does I/O, blocks, or spawns work: `func(ctx context.Context, …)`. Never store a `Context` in a struct field; pass it down the call chain. Never pass `nil` — use `context.TODO()` only as a temporary, flagged placeholder. The `containedctx`/`contextcheck` linters enforce this.

### 6.4 Every external call is bounded by a deadline — M

Network, database, RPC, subprocess, lock acquisition that can wait — every one runs under a context with a timeout or deadline. A hung call is worse than a failed one: a failure is visible, a hang ties up a goroutine and a connection forever and cascades into resource exhaustion.

```go
ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
defer cancel()
resp, err := client.Do(req.WithContext(ctx))
```

`defer cancel()` is mandatory even on the success path — a leaked `cancel` leaks a timer and a goroutine (`govet`'s `lostcancel` catches the obvious cases).

### 6.5 Cleanup that must outlive cancellation runs on a fresh bounded context — R

When the request context is already cancelled but a compensating write *must* still happen (release a resource, record a terminal state), derive a new, **bounded** context from `context.Background()` for just that operation. It must still have a timeout — "must complete" never means "may hang."

```go
// The stream is gone, but the machine must be released.
cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
defer cancel()
releaseMachine(cctx, id)
```

### 6.6 Protect process-local shared state; document the guarantee — M

Process-local mutable data touched by more than one goroutine goes through a `sync.Mutex`/`RWMutex` or a channel — but first apply the hierarchy above and ask whether it needs to be shared at all. Do **not** add an in-process lock to coordinate state whose source of truth is the datastore: the DB already serializes it (§7), and a redundant in-process lock only adds contention and a second, weaker consistency story. Every exported type states its concurrency contract in its doc comment: *safe for concurrent use*, *not safe*, or *safe if the caller holds X*. The `-race` detector runs in CI (§13.2) — it is the only thing that reliably finds the races review misses.

### 6.7 Mutex hygiene — R

The zero value of `sync.Mutex` is ready to use. Embed it as a non-pointer, unexported field; never copy a struct that contains one after first use (`govet copylocks` enforces this). Hold the lock for the shortest possible span, and **never call an external function, callback, or interface method while holding it** — copy what you need, unlock, then call. That single rule kills most Go deadlocks and priority inversions. The non-pointer-field rule targets a `*sync.Mutex` *struct field*; a `map[key]*sync.Mutex` used for per-entity (striped) locking is a correct and distinct pattern — there the pointer is what lets one lock instance serialize each key.

### 6.8 Channels: unbuffered or size 1, else justify — R

An unbuffered channel is a synchronization point; size 1 is a one-slot handoff. Any larger buffer is a queue whose capacity you must justify and whose full-behavior you must define — an unjustified buffer is a latent backpressure bug. Close a channel from the **sender only**, exactly once; closing from the receiver or twice panics. Sending on a closed channel panics — design ownership so it can't happen.

### 6.9 Fan-out uses `errgroup` — R

For concurrent subtasks where any failure should cancel the rest and propagate, use `golang.org/x/sync/errgroup` (with `SetLimit` for bounded parallelism). It gives every child a lifecycle, propagates the first error, and cancels siblings — the structured-concurrency analogue of HRP's `TaskGroup`. Bare `go` + a manual `WaitGroup` + a shared error variable is error-prone; reserve it for cases `errgroup` genuinely can't express.

### 6.10 Atomics for flags and counters; lock-free by design, not by accident — R

A bool or counter shared across goroutines uses `sync/atomic` (the typed `atomic.Bool`, `atomic.Int64`, etc.), not a mutex around a plain field. For structured state shared *across processes*, the answer is the datastore (§7), not a hand-rolled atomic structure. A deliberate, reviewed lock-free design built on atomics and DB-level primitives is endorsed — often the most concurrent *and* most reliable option. What's banned is an *ad-hoc* lock-free data structure assembled from raw atomics with no clear memory model: that's a race waiting to happen.

---

## 7. State & Data Integrity

The section no existing Go standard has, and the one that matters most for software that holds state across processes, restarts, and retries. These rules generalize the failure modes that recur in stateful Go services: torn writes, clobbered transitions, stranded resources, and double-applied retries. Treat a violation here as a latent data-corruption incident, not a style nit.

### 7.1 Guard every state transition with its expected current state — M

A write that *advances* state must be conditional on the state it expects to find, so two concurrent writers (or a writer racing a timeout/sweeper/callback) cannot double-apply or clobber. In SQL this is a `WHERE status = $expected`; in memory it is a compare-and-swap or a check under the same lock. An unconditional "set status = terminal" keyed only by id is the single most dangerous line in a stateful system: it will eventually overwrite a newer state with a stale one.

```go
// Guarded: a row already advanced past 'dispatching' is left untouched.
tag, err := db.Exec(ctx,
    `update tasks set status='failed', failed_at=now()
     where id=$1 and status='dispatching'`, id)
if err != nil { return fmt.Errorf("fail task %d: %w", id, err) }
// tag.RowsAffected()==0 means someone else moved it — that is information, act on it.

// Unguarded — clobbers whatever state the row is in now. BANNED.
_, _ = db.Exec(ctx, `update tasks set status='failed' where id=$1`, id)
```

**Corollary — never ignore `RowsAffected` on a guarded write.** Zero rows is not success; it means the guard rejected you (already terminal, cancelled, or claimed by another worker). Decide what that means and handle it.

### 7.2 Multi-step state changes are atomic or they are wrong — M

If two or more writes must both land for the system to be consistent (mark a task done *and* release its machine; insert a ledger row *and* flip a flag), they happen in **one transaction**. A sequence of independent statements tears on a crash, a context cancellation, or an error between them — leaving a half-state that no later code expects. If the writes span systems that can't share a transaction, use the outbox pattern (§7.5), not hope.

```go
tx, err := db.Begin(ctx)
if err != nil { return err }
defer tx.Rollback(ctx) // no-op after Commit; safe on every error path
if _, err = tx.Exec(ctx, `update tasks set status='done' where id=$1 and status='running'`, id); err != nil {
    return err
}
if _, err = tx.Exec(ctx, `update machines set status='ready' where id=$1`, mID); err != nil {
    return err
}
return tx.Commit(ctx)
```

### 7.3 "Best-effort" must never carry a state-critical transition — M

It is fine to fire a metric, a notification, or a cache refresh best-effort and swallow its error. It is never fine to do that with a write that other code's correctness depends on. If losing the write corrupts state or strands a resource, it is by definition *not* best-effort — it belongs in the guarded transaction (§7.1, §7.2), and its failure must propagate. Detached, error-swallowing writes (`_, _ = db.Exec(...)` on a separate connection, in a fire-and-forget goroutine) are the classic way a "released the machine" or "recorded the charge" step silently doesn't happen.

### 7.4 Anything retried or redelivered is idempotent — M

At-least-once is the default for every boundary that can retry: provider callbacks, queue consumers, webhook receivers, restart-recovery, cron sweepers. Each such operation is keyed by a stable dedupe id and is safe to apply twice — via a unique constraint, an `on conflict do nothing/do update` upsert, or a status guard (§7.1) that no-ops the second application. "It'll only be delivered once" is never true in a distributed system.

```go
_, err := db.Exec(ctx,
    `insert into ledger (task_id, cents) values ($1,$2)
     on conflict (task_id) do nothing`, id, cents) // second delivery is a no-op
```

### 7.5 Cross-boundary side effects that must not be lost use an outbox — R

A side effect that has to survive (a customer webhook, an email, a downstream event) is not fired inline where a post-commit crash loses it. Write it to an outbox table **in the same transaction** as the state change, and drain it with an idempotent (§7.4) sender. Inline "commit, then call the network" loses the effect on any crash in the gap; "call the network, then commit" double-fires on rollback.

### 7.6 Every non-terminal state has a guaranteed exit — M

For each state a resource or task can occupy, answer: *what moves it out if the happy path never completes?* A process can vanish, a network can black-hole, a goroutine can be cancelled mid-flight. Every non-terminal state needs a timeout, sweeper, or reconciler that eventually forces it to a terminal state — otherwise a single lost message strands the entity forever. A state machine with a state that has no failure exit is an incident waiting for the right outage.

### 7.7 Reconcile ownership; no resource is stranded by a terminal owner — M

When an entity (a task, a job, a lease) reaches a terminal state, the resources it held (a machine marked busy, a slot, a lock, a lease row) must be reclaimable. Provide a reconciler that detects "resource held by an owner that is already terminal/gone" and frees it — at startup (recover from a crash mid-transition) and periodically (catch torn writes from §7.2 violations that slip through). Boot recovery that only handles the *in-flight* states, and ignores resources orphaned by an *already-terminal* owner, is a half-measure that leaks capacity over time.

### 7.8 Don't trust cross-process state; reconcile against the source of truth — R

In-memory belief on one host (a pool's slot count, a cache of remote status) drifts from reality on the other host after a restart, a partition, or a dropped message. Treat local state as a hint; reconcile it against the authoritative store on a cadence and on reconnect. Never let two sides each believe they own the same resource.

---

## 8. Resource Management

### 8.1 Acquire then immediately `defer` the release — M

Files, connections, locks, response bodies, `context` cancels, transactions: the line after acquisition is the deferred release. This survives every return path and every panic — the Go equivalent of RAII. Manual close in the mainline, matched by hand to each return, is banned.

### 8.2 Close response bodies and check row iteration — M

`http.Response.Body` is always closed (`bodyclose`). `sql.Rows` is always closed *and* `rows.Err()` is checked after the loop — a partial scan that ends on a connection error otherwise looks like a clean, short result set (`rowserrcheck`, `sqlclosecheck`). These are silent-data-loss bugs, not nits.

```go
rows, err := db.Query(ctx, q, args...)
if err != nil { return err }
defer rows.Close()
for rows.Next() { ... }
return rows.Err() // BANNED to omit — a mid-iteration failure hides here
```

### 8.3 Bound every pool, client, and buffer — R

HTTP clients get explicit timeouts (the default `http.Client` waits forever); connection pools get max sizes; anything that reads untrusted input gets a size cap (`io.LimitReader`, max body size). Unbounded is a DoS and an OOM waiting to happen.

### 8.4 Stop your tickers, timers, and watchers — R

`time.Ticker`, `time.Timer`, file watchers, and subscriptions are stopped/closed when their owner exits, via `defer`. A `time.Tick` that never stops is a permanent goroutine + timer leak; prefer `NewTicker` + `defer t.Stop()`.

---

## 9. Performance

For a high-reliability service at scale, throughput and low contention are design goals, not afterthoughts — a system that can't keep up sheds load, and shed load is a reliability failure. Design for concurrency; then *measure* to confirm. The discipline cuts both ways: guessing at bottlenecks is wrong more often than right, and micro-optimizing cold code trades real clarity for imaginary speed.

### 9.1 Profile before optimizing — R

`pprof` (CPU, heap, block, mutex) and `testing.B` benchmarks. No optimization lands without a before/after measurement. Guessing the bottleneck is wrong more often than right.

### 9.2 Preallocate when the size is known — R

`make([]T, 0, n)` and `make(map[K]V, n)` when you know the count, to avoid repeated growth-and-copy. `prealloc`/`makezero` linters help.

### 9.3 Build strings with `strings.Builder`, not `+=` in a loop — R

`+=` in a loop is O(n²) allocation. `strings.Builder` (or `bytes.Buffer`) is linear.

### 9.4 Minimize allocation on hot paths — R

In code that runs at high frequency: reuse buffers (a `sync.Pool` where ownership is clear), avoid `interface{}` boxing, avoid `defer` only if a profile proves it dominates the tight loop (it rarely does on modern Go). Pass large structs by pointer, small ones by value. Don't apply any of this to cold code — it costs clarity for nothing.

### 9.5 Right structure for the access pattern — R

| Pattern | Structure |
|---|---|
| Membership | `map[T]struct{}` |
| FIFO / deque | `container/list` or a ring buffer; channel if cross-goroutine |
| Bounded work queue | buffered channel (§6.8) |
| Counting | `map[T]int` |
| Concurrent map, low contention | `sync.Map` (else mutex + `map`) |

### 9.6 Design for concurrency and throughput — R

Reducing contention is a first-class goal. These techniques are endorsed as *deliberate, measured* choices — not premature cleverness:

- **Lock-free coordination** — atomics and DB-level primitives (`FOR UPDATE SKIP LOCKED` work queues, advisory locks, status-guarded CAS) in preference to a coarse process-wide mutex (§6).
- **Batching / coalescing** — collapse high-frequency writes nobody reads in real time (e.g. a per-entity heartbeat) onto a periodic flush, to kill write-amplification.
- **Sharding / striping** — a `map[key]*sync.Mutex` or partitioned counters to break up contention on a hot lock.
- **Short-TTL caching with invalidation** — avoid re-reading data that's immutable for a window on every request.

Each is justified by a measurement (§9.1) and documented (§17.2). The bar is "deliberate and measured," not "avoided."

---

## 10. Logging & Observability

### 10.1 Structured logging only — M

Use `log/slog` (or an equivalent structured logger) with key/value pairs. No `fmt.Println`, no string-interpolated log messages — a log aggregator groups by a stable message template, and interpolation makes every line unique and ungroupable. `forbidigo` can ban `fmt.Print*` in production code.

```go
log.Info("analysis dispatched", "task_id", id, "machine_id", mID, "provider", p) // groupable
log.Info(fmt.Sprintf("dispatched %d to %d", id, mID))                            // BANNED
```

### 10.2 Correct levels — M

| Level | When |
|---|---|
| `Debug` | Diagnostic detail, off in production |
| `Info` | Normal operations: startup, shutdown, lifecycle transitions |
| `Warn` | Recoverable surprises: retries, fallbacks, a guard that no-op'd |
| `Error` | Failures with material impact needing human attention |

A condition the system handles automatically is `Warn`, not `Error`. Logging recoverable events as `Error` trains operators to ignore errors.

### 10.3 Never log secrets — M

Tokens, keys, passwords, full PII: redacted before logging. Implement redaction on the secret type (a `String()`/`LogValue()` that masks) so it can't leak by accident.

### 10.4 Propagate a correlation ID through `context` across every component — R

Any operation that spans goroutines, services, or hosts carries an id (request id, task id, trace id) threaded through `context` and emitted on every log line and span. When something breaks across a boundary, this is the only thing that reconstructs the timeline. Adopt OpenTelemetry for distributed traces where the topology warrants it.

### 10.5 Emit a metric for every handled failure — R

A retry, a fallback, a guard that rejected a stale write (§7.1), a force-fail by a sweeper (§7.6) — each increments a counter. Silent self-healing that emits no signal hides a degrading system until it falls over.

### 10.6 Use context-aware log calls — M

Always use `slog.InfoContext(ctx, ...)` instead of `slog.Info(...)`. Context-aware calls enable trace correlation via context baggage (§10.4). The `sloglint` linter enforces this.

---

## 11. Configuration

### 11.1 Typed config, loaded and validated at startup — M

All configuration parses into a typed struct at process start, with every field validated for presence and range. No reaching into `os.Getenv` scattered through the code.

### 11.2 Fail fast, listing every bad field — M

Invalid config exits immediately, before any work, with a message naming *all* the bad fields at once (not one-at-a-time). Discovering bad config at 2am when the code path finally runs is the failure this prevents.

### 11.3 No secrets in source or VCS — M

Environment, secret manager, or mounted secret files. Config files with secrets are git-ignored. A committed secret is a rotation event.

### 11.4 Log the resolved config at startup, secrets masked — R

The full effective configuration, secrets redacted, logged once at boot. Makes "which config is this instance actually running" answerable from the logs.

---

## 12. Security

### 12.1 Validate all external input — M

Type, range, format, and size, at the boundary (§4.5). Untrusted input is never used to build a path, a query, a command, or a URL without validation.

### 12.2 `crypto/rand` for anything security-sensitive — M

Tokens, nonces, session ids, salts: `crypto/rand`. `math/rand`/`math/rand/v2` is a PRNG for simulations and jitter, never for secrets. `gosec` flags the misuse.

### 12.3 Constant-time comparison for secrets — M

```go
if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
    return ErrUnauthorized
}
```

`==` on a token leaks timing about the first differing byte.

### 12.4 Parameterized queries and safe templates only — M

SQL via placeholders and args, never string concatenation or `fmt.Sprintf` into the query. HTML via `html/template` (contextual auto-escaping), not `text/template` or hand-built strings. Shell via `exec.Command(name, args...)`, never a constructed shell string. These three close the injection trifecta.

### 12.5 Guard outbound requests built from user input — R

A URL, host, or address derived from user input is validated against an allowlist and blocked from internal/link-local/loopback ranges before the request is made — SSRF is a top cause of cloud breach. Bound the request with a timeout (§6.4) and disable or constrain redirects.

### 12.6 Supply chain: pin, verify, scan — M

`go.mod`/`go.sum` committed and verified (module checksum DB on). `govulncheck` runs in CI and blocks on a known-exploitable vuln in a reachable path. `gosec` runs in CI. Dependency updates are reviewed and tested, not auto-merged. Known-vulnerable deps in a reachable path are fixed within 48 hours.

### 12.7 `unsafe` and `reflect` on untrusted data are banned — M

`unsafe` defeats every memory-safety guarantee Go gives you; using it on attacker-controlled data is an exploitable hole. `unsafe` is permitted only for documented low-level interop, with a comment stating the layout invariant that makes it sound. Reflection over untrusted input must bounds- and type-check every access.

---

## 13. Testing

### 13.1 Table-driven tests with subtests — R

The Go idiom for behavior coverage. Use `t.Run` per case so failures name themselves; `t.Parallel()` where the case is isolated.

### 13.2 `-race` always in CI — M

`go test -race ./...` on every PR. The race detector finds the concurrency bugs (§6) that no review reliably catches. A data race is a build failure, not a flake to retry.

### 13.3 Coverage floors on core logic — M

≥ 80% on packages carrying business/state logic; the state machine (§7), error paths, and concurrency primitives are covered, not just the happy path. Coverage is a floor, not a goal — a covered line that asserts nothing is theater.

### 13.4 Test the failure modes, not just the happy path — R

Every function that can fail has a test that triggers the failure and asserts: the right error (`errors.Is`/`As`), no corrupted state left behind, the resource released. For state machines (§7), test the concurrent and the retried path explicitly — two writers racing a transition, a callback delivered twice, a sweeper firing during completion.

### 13.5 Deterministic time and no goroutine leaks — M

No `time.Now()` in code under test — inject a clock. No real sleeps for synchronization in tests. Verify packages that spawn goroutines with `goleak` so a leak fails the test instead of degrading production.

### 13.6 Fuzz the parsers — R

Every decoder of untrusted bytes (wire formats, file parsers, request decoders) gets a Go native fuzz target. Fuzzing finds the edge cases — panics, overruns, infinite loops — that hand-written cases miss.

### 13.7 Separate the test tiers — R

Unit (no I/O, milliseconds) run by default; integration (real services) and e2e behind build tags so the fast suite stays fast and the slow suite is opt-in.

---

## 14. Generics & Modern Go

### 14.1 Generics to remove real duplication or restore type safety — R

Reach for type parameters when you are otherwise copy-pasting a function per type, or replacing what would be `any` plus assertions. Don't add type parameters speculatively — a function used at one type should take that type. Keep constraints as loose as the body allows (`any`, `comparable`, or a small interface), no looser.

### 14.2 Prefer the standard library's generic helpers — REC

`slices`, `maps`, `cmp`, and `sync/atomic`'s typed values exist — use them instead of hand-rolling or boxing through `any`.

### 14.3 Functional options for extensible constructors — REC

When a constructor has many optional parameters, use the options pattern instead of a growing parameter list or a mutable public config struct:

```go
func NewServer(addr string, opts ...Option) *Server
WithTimeout(d time.Duration) Option
```

---

## 15. Modules & Dependencies

### 15.1 Tidy, minimal, committed — M

`go.mod` and `go.sum` committed; `go mod tidy` clean in CI. Use the standard library before adding a dependency — every dep is attack surface and maintenance.

### 15.2 No `replace` directives in shipped builds — R

`replace` is for local development. A `replace` in a release `go.mod` hides what's actually built and breaks consumers.

---

## 16. Tooling

### 16.1 Required tools — M

| Tool | Purpose | Enforcement |
|---|---|---|
| `gofmt` / `gofumpt` | Formatting | CI, zero diff |
| `go vet` | Suspicious constructs (all analyzers) | CI, clean |
| `golangci-lint` | Aggregate lint (38+ linters, see §16.2) | CI, zero issues |
| `govulncheck` | Reachable CVEs in dependencies | CI, blocks on exploitable |
| `nilaway` | Inter-procedural nil-dereference analysis | CI, advisory |
| `go test -race -cover` | Tests, race detection, coverage | CI, thresholds |
| `goleak` | Goroutine-leak detection | In tests |
| pre-commit hook | Local fmt + vet + lint | All contributors |

### 16.2 `golangci-lint` baseline — M

This config is the mechanical half of the standard. Tune per project, but only loosen a linter with a written reason.

```yaml
# .golangci.yml
run:
  timeout: 5m
  tests: true

linters:
  enable:
    # --- Correctness ---
    - errcheck         # §4.1 — unchecked errors
    - errorlint        # §4.3 — %w / errors.Is/As correctness
    - bodyclose        # §8.2 — unclosed response bodies
    - sqlclosecheck    # §8.2 — unclosed sql.Rows/Stmt
    - rowserrcheck     # §8.2 — missing rows.Err()
    - noctx            # §6.3 — http requests without context
    - contextcheck     # §6.3 — context propagation
    - containedctx     # §6.3 — context stored in struct
    - nilerr           # returning nil on non-nil error
    - nilnesserr       # returning nil error when nilness known
    - exhaustive       # §3.4 — non-exhaustive enum switch
    - copyloopvar      # stale loop variable copies
    - durationcheck    # bad time.Duration arithmetic
    - makezero         # §9.2 — make([]T, len) then append
    - wastedassign     # dead assignments
    - musttag          # missing struct tags
    - fatcontext       # context misuse in nested calls
    - errchkjson       # unchecked json.Marshal/Unmarshal
    - forcetypeassert  # §3.3 — bare type assertions
    - recvcheck        # mixed pointer/value receivers
    - protogetter      # proto field access via getters
    - gocritic         # correctness + performance checks

    # --- Performance ---
    - perfsprint       # fmt.Sprintf replaceable with faster alternatives
    - prealloc         # §9.2 — slice pre-allocation
    - mirror           # wrong bytes/strings patterns
    - unconvert        # unnecessary type conversions
    - unparam          # unused function parameters

    # --- Security ---
    - gosec            # §12 — security

    # --- Observability ---
    - sloglint         # §10.6 — context-aware slog calls
    - loggercheck      # logger API misuse
    - spancheck        # OpenTelemetry span issues

    # --- Style ---
    - forbidigo        # §10.1 — ban fmt.Print*
    - intrange         # modernize for loops (Go 1.22+)
    - modernize        # Go modernization opportunities
    - misspell         # spelling
    - predeclared      # shadowing builtins
    - revive           # naming, exported-doc, early-return
    - usestdlibvars    # use http.MethodGet etc.

    # --- Test quality ---
    - testifylint      # testify assertion best practices

    # --- Always on (default) ---
    # staticcheck, unused, ineffassign

linters-settings:
  errcheck:
    check-blank: true          # §4.1 — `_ =` on an error is flagged
  govet:
    enable-all: true
  exhaustive:
    default-signifies-exhaustive: true
  forbidigo:
    forbid:
      - p: ^fmt\.Print.*$
        msg: use the structured logger (§10.1)
  gocritic:
    enabled-checks:
      # correctness
      - badLock
      - badSorting
      - builtinShadowDecl
      - externalErrorReassign
      - nilValReturn
      - sloppyReassign
      - sortSlice
      - sprintfQuotedString
      - sqlQuery
      - syncMapLoadAndDelete
      - truncateCmp
      - unnecessaryDefer
      - weakCond
      # performance
      - appendCombine
      - indexAlloc
      - rangeExprCopy
      - rangeValCopy

issues:
  exclude-rules:
    - path: _test\.go
      linters: [errcheck, gosec, forbidigo]   # relaxed in tests
```

> Note: this config enforces a large share of §3, §4, §6, §7, §8, §9, §10, and §12 automatically. It catches bare type assertions, unchecked errors, missing context, silent error swallowing, stale loop variables, inefficient formatting, missing proto getters, and context-less logging before code review. Tune per project, but only loosen a linter with a written reason.

### 16.3 Deep analysis tools — R

Beyond the linter, two deeper analysis tools complement the build gate:

- **`govulncheck`** — scans dependencies for known CVEs at the symbol level: only warns when the vulnerable code path is actually reachable, unlike manifest-only scanners. Run per module (`govulncheck ./...`). Zero exploitable vulnerabilities in reachable code.
- **`nilaway`** — Uber's inter-procedural nil-dereference analyzer. Traces nil flows across function boundaries that no other tool detects. Run as `nilaway ./...`. Findings are advisory but warrant investigation.

---

## 17. Documentation

### 17.1 Package and exported-symbol docs — M

Each package has a doc comment (a `doc.go` if it's substantial). Each exported symbol has a godoc comment that starts with its name and adds information beyond the signature: preconditions, invariants, error conditions, ownership, concurrency safety. If deleting the comment loses nothing, the comment was wrong.

### 17.2 Comment the *why* — R

The code shows *what*. Comments explain why this algorithm, why this ordering, why this guard, why this timeout value. Non-obvious concurrency, state-machine invariants, and deliberate trade-offs get a comment. Tie hard-won reasoning to a stable reference (a ticket id, a review id) so it survives refactors.

### 17.3 `ARCHITECTURE.md` — R

Top-level: component graph, data flow, ownership model, threading model, and — for any stateful service — the **state machines** (the legal states, transitions, and which component owns each). A reviewer can't catch a §7 violation they can't see; this document makes the invariants reviewable.

### 17.4 `DECISIONS.md` — REC

What was chosen, what was rejected, and why. Stops the team re-arguing settled questions in six months.

---

## Appendix A: Banned Patterns

| Pattern | Sev. | Use Instead |
|---|---|---|
| Unchecked error / `_ =` on a fallible call | M | check + wrap (§4.1) |
| `_, _ = db.Exec(...)` on a state-critical write | M | guarded write in a tx, error propagated (§7.1–7.3) |
| Unconditional `set status = X where id = …` | M | guard with `and status = $expected` (§7.1) |
| Multiple dependent writes outside a transaction | M | one tx, or outbox (§7.2/7.5) |
| `panic` for an ordinary error | M | return `error` (§5.2) |
| Bare `go f()` (no lifecycle, no recover) | M | managed + panic-guarded goroutine (§6.1/6.2) |
| External call with no context deadline | M | `context.WithTimeout` (§6.4) |
| `context.Context` stored in a struct | R | first function parameter (§6.3) |
| Mutex copied by value | M | non-pointer field, don't copy (govet copylocks, §6.7) |
| Holding a lock across an external/callback call | R | copy, unlock, then call (§6.7) |
| In-process mutex guarding state whose source of truth is the datastore | R | DB-level concurrency control (§6, §7) |
| Buffered channel with unexplained size | R | unbuffered / size 1 / justify (§6.8) |
| `any`/`interface{}` as a data carrier | R | concrete type or generics (§3.2) |
| Unchecked type assertion `x.(T)` | R | comma-ok form (§3.3) |
| `iota` enum whose zero is a valid state | R | start at 1, reserve 0 (§3.4) |
| `math/rand` for secrets/tokens | M | `crypto/rand` (§12.2) |
| `==` on secrets | M | `subtle.ConstantTimeCompare` (§12.3) |
| String-built SQL / HTML / shell | M | placeholders / `html/template` / arg slice (§12.4) |
| `unsafe` without a layout-invariant comment | M | safe alternative (§12.7) |
| Unclosed response body / `sql.Rows`; missing `rows.Err()` | M | defer close + check (§8.2) |
| `http.Client{}` with no timeout | R | set timeouts (§8.3) |
| `time.Now()` in code under test | M | injected clock (§13.5) |
| `fmt.Print*` for logging | M | structured logger (§10.1) |
| Logging an error and also returning it | R | handle once (§4.2) |
| `os.Exit` / `log.Fatal` outside `main` | R | return error (§5.4) |
| Mutable package-level state | R | dependency injection (§11/§6) |
| `nolint` without a reason comment | R | `//nolint:linter // why` |

## Appendix B: File Template

```go
// Package dispatch assigns queued tasks to ready machines.
//
// It owns the queued→dispatching→running transition; see ARCHITECTURE.md
// for the full task state machine.
package dispatch

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
)

// ErrNoMachine is returned when no ready machine matches the task's spec.
var ErrNoMachine = errors.New("dispatch: no ready machine")

// Dispatcher assigns tasks to machines.
//
// Safe for concurrent use: all state lives in the store; the Dispatcher
// itself holds no mutable shared fields.
type Dispatcher struct {
	store Store
	log   *slog.Logger
}

// NewDispatcher constructs a Dispatcher. store must be non-nil.
func NewDispatcher(store Store, log *slog.Logger) *Dispatcher {
	if log == nil {
		log = slog.Default()
	}
	return &Dispatcher{store: store, log: log}
}

// Assign binds task id to a ready machine and advances it to 'dispatching'.
// It returns ErrNoMachine if none is available; the task is left 'queued'.
// The transition is guarded, so a concurrent Cancel cannot be clobbered.
func (d *Dispatcher) Assign(ctx context.Context, id TaskID) (MachineID, error) {
	m, err := d.store.ClaimReadyMachine(ctx, id) // guarded tx inside (§7.1/7.2)
	switch {
	case errors.Is(err, ErrNoMachine):
		return 0, err
	case err != nil:
		return 0, fmt.Errorf("assign task %d: %w", id, err)
	}
	d.log.InfoContext(ctx, "task dispatched", "task_id", id, "machine_id", m)
	return m, nil
}
```

## Appendix C: Pre-Merge Checklist

1. `gofmt`/`gofumpt` — no diff
2. `go vet ./...` — clean
3. `golangci-lint run` — zero issues (38+ linters; no unexplained `//nolint`)
4. `go test -race ./...` — passes
5. Coverage meets the floor on changed core logic
6. `gosec` — no unaddressed high severity
7. `govulncheck ./...` — no reachable known vuln
8. Every new exported symbol has a godoc comment that earns its space
9. Every new state transition is **guarded** (§7.1) and has a test for the concurrent + retried path
10. Every multi-write that must be consistent is in one transaction (§7.2); every retried path is idempotent (§7.4)
11. Every new goroutine has an owner, a stop condition, and a panic guard (§6.1/6.2)
12. Every new external call has a context deadline (§6.4)
13. No swallowed errors on state-critical writes (§7.3); no unguarded `set status`
14. `ARCHITECTURE.md` / `DECISIONS.md` updated if a state machine or architecture changed

## Appendix D: Incremental Adoption

For an existing codebase, adopt in this order — each phase is standalone-valuable:

**Weeks 1–2 — Mechanical baseline.** Land the §16.2 `golangci-lint` config (start with `errcheck`, `govet`, `staticcheck`, `bodyclose`, `rowserrcheck`, `sqlclosecheck`; add `gosec`, `govulncheck`, `nilaway`, `-race` to CI). Fix what it surfaces. This alone removes a class of silent-failure bugs.

**Weeks 3–4 — Error spine.** Enforce wrap-with-`%w` + `errors.Is/As` (`errorlint`), kill `_, _ =` on fallible calls (`check-blank`), and audit every error path for the "logged and continued as if fine" anti-pattern (§4.2).

**Weeks 5–6 — Concurrency.** Route every goroutine through a panic-guarded helper (§6.2), give each a lifecycle (§6.1), put a context deadline on every external call (§6.4), and add `goleak` to the packages that spawn goroutines.

**Weeks 7–8 — State integrity.** The highest-value phase. Audit every state transition for a guard (§7.1), every multi-write for a transaction (§7.2), every retried path for idempotency (§7.4), and every non-terminal state for a guaranteed exit + ownership reconciler (§7.6/7.7). Write `ARCHITECTURE.md`'s state-machine section first — you cannot audit an invariant you haven't written down.

**Ongoing.** Retrofit structured logging + correlation IDs, fuzz the parsers, raise coverage floors, and introduce domain `NewType`-style aliases at module boundaries.

Partial adoption beats no adoption — but for a stateful service, do not stop before Phase 4. The state-integrity rules are the ones that separate "passes review" from "doesn't corrupt data at 3am."
