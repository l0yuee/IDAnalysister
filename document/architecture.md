# idanalysister — Architecture

## Project boundaries in 3.0

`joint.inspect_call` uses one route and the choices that selected its target throughout replay. A path identifier is local to that query. The return trace, object observation and argument slots share a bounded context. Publication distinguishes structural coverage, condition verification and evidence completeness. The existing independent query APIs remain available.

`documents` validates stored results as data. It never dispatches extension factories. `project.ReviewProject` binds each record to a session snapshot and checks target, site and argument identity. An archive contains one active history, optional read-only comparison histories, collected evidence and a separate inbox of peer decisions. An unrecognized build cannot grant permission to jump or rerun. File checksums detect accidental change and provide no authentication.

The command line and native plugin call the same target preview and report queries. `api.automation` periodically publishes immutable progress parts using an atomic manifest. Call sites need a matching plan and dependency checks before reuse. When a part is missing, that part can be recomputed. Offline display never opens the original program.

See [projects](project-v3.md), [engine](engine-v3.md), [workflow](workflow-v3.md) and [automation](automation-v3.md) for public contracts and limits. Historical sections below describe their underlying components.

## 1. Goal and constraints

`idanalysister` extracts call-site arguments, tracks their use inside a
function and traces scalar values across direct calls. Calling-convention
templates, per-argument type hints and per-function signatures describe
the relevant layouts. It runs inside IDAPython (IDA Pro ≥ 9.3,
Python ≥ 3.13) using public IDA modules. Unresolved values carry a reason
in `Unknown`. Invalid query inputs and export errors raise exceptions so a
caller can correct a request or choose another destination.

## 2. Module boundaries

`ParamExtractor` connects the analysis engines to a database through
`IdaPort`. The optional native UI calls the same public analysis API as a
script. The modules below live under `src/idanalysister/`.

```
adapters/ida_port.py         IdaPort — database access and change notifications
adapters/ida_port_impl.py    concrete implementation over ida_ua/idautils/ida_gdl/
                              ida_bytes/ida_funcs/ida_frame/ida_typeinf/ida_nalt/ida_idp
adapters/fake_port.py        in-memory IdaPort test double (no IDA needed)
adapters/idb_events.py       IDB and processor hooks for database edits
adapters/ida_operand_decode.py  pure helpers that undo IDA's lossy operand encoding
adapters/x86_implicit.py     pure table of what x86 instructions change beyond their operands
adapters/hexrays_backend.py  optional ida_hexrays cross-check (see §10)

core/                        graphs, dataflow lattice, caching — zero ida_* imports
interproc/queries.py         public query validation and revision checks
interproc/session.py         per-query layouts, summaries and caller references
interproc/models.py          immutable function, call and scalar relations
interproc/summary.py         forward dataflow over one function
interproc/origins.py         calling contexts and bounded scalar substitution
locators/                    instruction-form strategies (the extension mechanism)
conventions/                 calling-convention templates, inference, custom builder
postproc/                    post-processor interface + built-ins + registry
typespec/                    per-argument type declaration (binds postproc to an index)
config/                      declarative dict → convention/type-spec construction
api/facade.py                ParamExtractor and per-target call plans
api/revision.py              per-session cache invalidation
api/batch.py                 cooperative job scheduler and progress snapshots
api/results.py               public result dataclasses
api/analysis.py              report queries, grouping, statistics and comparisons
api/reporting.py             JSON encoding and atomic file output
api/exports.py               CSV and HTML views of call-site reports
ui/                          native plugin, dialogs and presentation models
```

The engines, locators, conventions and post-processors use the injected
port. IDA-specific imports stay in the concrete adapters and native UI.
Tests can inject `FakeIdaPort` and use the report and presentation code
without an IDA installation. The plugin entry point lives separately in
[`plugins/idanalysister_plugin.py`](../plugins/idanalysister_plugin.py).

## 3. The value lattice (`core/values.py`)

Every resolution result is one of:

- **`Unknown(reason, detail)`** — could not be statically determined.
  `reason` is a `core.diagnostics.UnknownReason` (`NO_DEFINITION_FOUND`,
  `DIVERGENT_PATHS`, `BUDGET_EXCEEDED`, `UNSUPPORTED_INSTRUCTION`,
  `MEMORY_READ_FAILED`, `LOOP_NON_CONVERGENT`, ...) so a failure is
  auditable rather than a silent black box.
- **`Concrete(value, kind)`** — a fully resolved immediate, folded
  arithmetic result, or memory content.
- **`MemoryRef(addr, value)`** — the result of a dereference: `addr` is
  where the value was read from, `value` is what was found there (usually
  `Concrete`, but `Unknown` if the read failed, in which case `is_known` is
  `False` for the `MemoryRef` too). Both are retained, so if
  `value` is itself a pointer (e.g. to a string), a post-processor can
  dereference further without the original address having been discarded
  — this is the mechanism behind requirement 3.1.3's "if the memory
  content is another pointer, retain it for further resolution."
- **`Symbolic(expr)`** — provably tracked through data flow but not a
  compile-time constant, e.g. `"arg0"` or `"ret(0x4010a0)"`.
  Inside a forward query, `ArgumentValue` also carries the argument
  index, source width, current view and transformations. Public results
  expose a `Symbolic` expression. Two views can have the same display
  text but cover different bits, so the engine compares the structured
  values before producing that text.
- **`MutatedRegion(base_expr, via)`** — memory relative to a tracked
  pointer was written through a non-constant offset (typically inside a
  loop); the pointer itself may still be fully known even though its
  contents are not tracked scalar-wise (see §6).

`core/merge.py` defines `join()`: two paths agreeing on a concrete value
stays concrete; disagreeing concrete values, differing symbolic
expressions, or anything joined with `Unknown` all collapse to `Unknown`
with an appropriate reason. (An `INT` and a `POINTER` with the same number
agree: the kind only says how the value was written down.) The framework never averages or picks one side
— a wrong concrete answer is worse than an honest `Unknown`.

## 4. Instruction model and caching

`core/insn_model.py` defines `Instruction`/`Operand` — a normalized,
architecture-agnostic view built once by `ida_port_impl._convert_instruction`
from `ida_ua.insn_t`/`op_t`. Beyond the obvious fields (mnemonic, operand
kind/register/displacement/immediate), each operand carries a parallel
`operand_written: tuple[bool, ...]` computed from IDA's own `CF_CHG1..CF_CHG8`
(and `operand_read`, from `CF_USE1..CF_USE8`, which is what distinguishes a
plain assignment from a read-modify-write such as `add [ebp-8], eax`)
instruction-feature bits (`ida_idp`). This is what lets the resolver
recognize "this instruction defines register/memory operand N" **generically,
for any instruction — including ones with no dedicated `Locator`** — rather
than needing a hardcoded mnemonic table to know what counts as a
definition site. It is the single biggest lever for requirement 3.1 form
#9 ("any other rare form... easily supportable"): even an instruction
nobody has written a `Locator` for is still correctly recognized as
*clobbering* a tracked location (yielding an honest `UNSUPPORTED_INSTRUCTION`
`Unknown` for its resolved value, rather than the resolver silently
skipping past a real definition).

Operand flags do not tell the whole story, so the adapter adds what they
leave out:

- `implicit_reg_writes` — registers changed without being named: `mul`
  writes `edx`, `cpuid` writes `ebx`, `rep stosd` writes `edi` and `ecx`.
  IDA reports none of these. The table is `adapters/x86_implicit.py`; the
  engines only see register numbers.
- `is_repeated` — a `rep` prefix, so the memory write covers a run of cells
  whose length is a runtime value.
- `takes_address` — `lea`: the operand flags are those of a load, but
  nothing is read.
- `is_control_transfer` — from `CF_CALL|CF_JUMP|CF_STOP` *or* a near/far
  code operand. IDA sets none of the three flags for a direct `jmp` or `jz`.
- `may_write_other_memory` — a store with no usable destination operand:
  string instructions without a prefix, scatters, `[ecx+4]` in 64-bit code.
- Facts only a few x86 instructions have are fields of
  `core/x86_model.X86Instruction`, a subclass, since the fields of
  `Instruction` belong to the frozen v2 interface. Every `Instruction`
  answers them with a default. `enters_kernel` (`syscall`, `int 80h`): the
  kernel may write through pointers it was given. `call_results`: what a
  call is known to leave in a register (`__x86.get_pc_thunk.bx`).
  `moves_stack_pointer`: `call __alloca_probe`. `local_call_target`: a call
  into the middle of the same function, which shares its registers and
  locals (a `__finally` block).

The adapter also completes the flow chart. If a block can be entered from
another function (GCC's `.cold` parts, shared tails), by a call, or by a
jump IDA could not follow, the address it is reached from is listed in
`pred_starts` although no block starts there. Every walk already stops with
`INDIRECT_CONTROL_FLOW` at such a block.

`core/bitslice.py` takes a narrower part of a value (`al` out of a constant
in `eax`, one byte out of a stored dword) and sign-extends it. What cannot
be computed is labelled, not passed off as the whole: the low byte of
`arg0` is `Symbolic("(arg0 & 0xff)")`. `computed()` there makes every value
that is computed from another one, and passes on where that came from: a
`Concrete` derived from the content of a variable has its address in
`from_memory`. Additional source addresses are kept in `memory_origins`.
Use `origins_of(value)` to enumerate all contributing reads, including those
used to choose an address. Locators should pass all input values to
`computed()`. One read-only input cannot rule out a stack alias if another
source is writable. See the [2.0.1 audit](audit-2.0.1.md).

### Cache invalidation across IDB edits

Each extractor owns bounded LRU caches for decoded instructions and
incoming code references, including misses. A changed byte can belong to
an earlier instruction, and a patched call can affect both the old and
new targets. Automatic invalidation therefore clears both caches in full.

1. `adapters.idb_events` observes edits including patches, function, frame
   and type changes, and code reference additions and removals. Hooks mark
   the session dirty and update a local revision without reading the IDB.
2. At query and batch step boundaries, `api.revision.RevisionGuard`
   checks the local revision and IDA's database change counter. It flushes
   stale instructions, references and adapter metadata. A manual
   `cache.invalidate()` also signals a revision change.
3. The backward resolver checks the cache generation before reuse and
   discards stale function, CFG and frame data. A locator registry change
   independently invalidates frame models because locators determine
   which instructions copy stack addresses.

During Hex-Rays decompilation, type annotations outside the target and
initial type library notifications can dirty caches without advancing the
main revision. A separate local type counter protects batch results that
depend on named declarations. Changes to the target's type still advance
the main revision. If hook setup raises or the database counter
cannot be read, the guard clears caches on each check. Ports without
change notifications or a working counter can require manual invalidation,
as does `auto_invalidate=False`. Use a context manager or `close()` to
detach observers. Previously returned results remain snapshots.

## 5. Locators — the extension mechanism (`locators/`)

Every argument-passing/value-producing instruction form is a
`locators.base.Locator`:

```python
class Locator(ABC):
    def matches(self, instr: Instruction) -> bool: ...
    def extract(self, instr, dest_operand, ctx: ResolutionContext) -> LocatorOutcome: ...
    def copied_value(self, instr, read) -> ValueLattice | None: ...             # optional, for plain moves only
    def apply_forward(self, instr, state: AbstractState) -> AbstractState: ...  # optional, has a safe default
```

`matches()` is cheap shape recognition (mnemonic + operand kinds) only.
`extract()` interprets an instruction the resolver has *already confirmed*
is a definition of `dest_operand` — it never has to figure out "is this the
right instruction," only "what value does it produce," recursing into
`ctx.resolve_register()` / `ctx.resolve_memory()` for source operands that
aren't yet resolved. `apply_forward()` is the equivalent transfer function
for the forward engine (§7); locators that don't override it get a safe
default (invalidate whatever the instruction writes).
`copied_value()` marks an instruction that only *moves* a value. Operand
flags cannot show this — `bsf ecx, [ebp-8]` writes and reads exactly like
`mov ecx, [ebp-8]` — so the forward engine carries a value into or out of
memory only if the matching locator says it is a move.

Built-in locators, one small module per family:

| Module | Forms covered |
|---|---|
| `register_locators.py` | `mov reg,reg` / `mov reg,imm` / `lea reg,[global]` / `xchg` / `cmov` |
| `arithmetic_locators.py` | `lea reg,[base+disp]` / `add`,`sub reg,imm` (constant folding) / `xor`,`sub reg,reg` zeroing |
| `memory_locators.py` | `mov reg,[mem]` — global, `[reg+off]` |
| `immediate_locators.py` | `mov [mem],imm` |
| `stack_locators.py` | `push` (any operand shape) / `mov [mem],reg` |
| `call_return_locators.py` | prior call's return register used as an argument |
| `extension_points.py` | documented ABC + a complete worked example (`not reg`), **not** auto-registered |

A **`LocatorRegistry`** is owned per `ParamExtractor` session (no shared
global mutable state), so adding a locator — `registry.register(MyLocator())`
— never touches `core/` and never affects another session. This is the
entire mechanism behind "adding a new argument-passing form requires only
writing a new component and registering it."

### Structural matching lives in the resolver, not the locator

A locator only answers "given that this instruction defines operand N, what
value does it produce" — it never decides *whether* an instruction is
relevant to a query. That decision (does this instruction write register R?
does this instruction write memory location `(base, disp)`?) is made
generically by `core.engine_backward.BackwardResolver` using
`operand_written` + operand shape, with one deliberate special case: a
`call` instruction is treated as a definition of the platform's return
register (`IdaPort.return_value_reg()`) even though it has no explicit
register operand naming it — this is what makes requirement 3.1 form #8
work without a `Locator` needing to special-case call semantics itself.

## 6. Backward resolution — call-site extraction (3.1)

`core.engine_backward.BackwardResolver` provides these primitives:

- **`resolve_register(reg, before_ea)`** — walk backward through the CFG
  (`core.cfg_model.CfgModel`, built from `IdaPort.get_flowchart_blocks`)
  looking for the definitions of `reg` that reach `before_ea`, and
  `join()` them. A visited key pairs the block with its pending query.
  Identical queries at a previously visited block are dropped. The query
  carries the mask and bits of later byte and word MOVs. More recent writes
  win on overlap. An older concrete definition can supply the remaining bits.
  Incomplete or symbolic input stays unknown. Distinct masks or values can
  revisit a block and still consume the same bounded search budget.
  The function's entry counts as a path of its own even when it is also
  the head of a loop. Definitions are compared by the bits they cover.
  `mov al, 5` says nothing about `ah` and only part of `eax`. A value
  computed from itself around a loop is `Unknown(LOOP_NON_CONVERGENT)`.
- **`resolve_memory(base_reg, disp, before_ea, size)`** — the workhorse for
  every memory-indirect form (global, stack, register-indirect struct
  access). It first works out every name the cell is known by:
  - *Stack cells* have one name: normally the offset from the stack
    pointer at function entry. It is the same for every register that is
    known to hold a stack address, so `[ebp-8]`, `[esp+18h]` and `[esi+4]`
    after `lea esi, [ebp-0Ch]` are recognized as one cell (see "Where
    registers point into the stack" below).
  - *Anything else* has a linear address if the base register's value can
    be resolved, and the literal `(reg, disp)` pair for as long as the
    register is not reassigned. Walking back past an assignment to the
    register takes the second name away.

  It then searches backward for writes that *overlap* the cell. A write that
  covers it supplies the value (sliced if it was wider); a write that covers
  only part of it gives `Unknown`. `push` is a write like any other. A write
  through a runtime index (`mov [esp+eax*4], edx`) or under `rep` has a
  known start but no known extent, and is reported as possibly aliasing the
  query. So is a write through a register of unknown value, if the address
  of the cell was taken before. Only if no write is found does it fall back to the IDB's static
  byte content, which is meaningful for globals; for a stack cell the honest
  answer is `Unknown(NO_DEFINITION_FOUND)`.
- **`resolve_argument_slot` / `resolve_pushed_argument`** — one stack
  argument of a call, by offset or by position among the pushes. Both look
  up the *slot*, because the n-th `push` before a call need not be what is
  in it: the argument may have been stored with `mov [esp+N], ...`, pushed
  before a nested call (`g(f(2), 1)`), pushed differently on each side of a
  branch (`f(x ? 1 : 2)`), or overwritten after the `push`. Two narrow
  writes that make up one slot are put together. The pushes themselves are
  counted only where IDA has no stack depths.
- **`resolve_at_instruction(ea)`** — interpret one already-identified
  instruction directly (used for pushes found by `collect_push_sequence`,
  in the case just mentioned).

All of them share a per-top-level-query `ResolutionBudget` (step count +
block count), even across recursive locator callbacks, so one argument's
resolution can never run unbounded — this is what keeps the <100ms target
achievable and makes pathological CFGs fail closed quickly rather than
hang. Looking up the value of an address's base register has a budget of
its own, so that a long hunt for it cannot use up the steps needed to find
the write; a limit on the total still applies. If that hunt does run out of
steps, the pointer may point anywhere, and the answer is
`Unknown(BUDGET_EXCEEDED)` rather than an older value.

### Where registers point into the stack (`core/stack_positions.py`)

`StackPositions` follows the stack address held by *every* register through
the CFG of one function. Nothing is assumed: `ebp` is a general register in
much of today's code, and `esp` can move by an amount that is not known
statically. IDA's stack deltas supply the effect of `push`, `pop` and
`call`; assignments are evaluated by the same locators as everything else.

- **Spaces.** An address is an offset in a *space*. `stack` counts from the
  stack pointer at function entry. `and esp, -16` and `sub esp, eax` leave
  the stack pointer somewhere that cannot be expressed that way and start a
  space of their own; so does a point where paths with different stack
  depths meet. `ebp`-relative cells keep their names across such a move.
- **Bounds.** Offsets in different spaces don't compare, but if the stack
  pointer only moved down, everything in the new space is below where it
  came from. That is enough to tell what is pushed after an `alloca` from
  the locals above it.
- **Somewhere.** A register can be known to point into the stack without it
  being known where: paths disagree, or `popa` may have restored it. A
  write through it may hit any local.

### The frame model (`core/frame_model.py`)

Both engines ask one `FrameModel` per function where a stack operand points
(it passes on what `StackPositions` knows) and who else can reach it.

- **What a call can change.** Everything below the stack pointer is
  destroyed. A local survives unless its address was taken (`lea`, `mov
  reg, esp`, a pushed `ebp` that points into the frame) at a point that can
  reach the call; then it is `Unknown(MUTATED_MEMORY_CONTENT)`, since the
  callee may have written to it.
- **How far such a pointer reaches.** If the database has a declared type
  for the variable, exactly that variable. Otherwise a pointer into a
  local can reach from the taken address up to the return address. For a
  pointer into the caller's stack arguments there is no known upper bound.
  The binary does not say where an untyped object ends. IDA shows
  the fields of a struct as separate
  variables, so `fill(&s)` followed by a read of `s.d` looks the same as
  `fill(&x)` followed by a read of an unrelated neighbour. Declaring the
  variable's type in IDA narrows the rule and recovers the neighbours.

- **Handlers.** What an exception handler in the same function writes counts
  as written by any call, since any call may throw. The return register does
  not hold the call's result on the way into a handler.

### What is still assumed

These are approximations on purpose. Each could, in principle, yield an
outdated value:

- Two registers with unresolvable values are assumed to point to different
  memory. There is no general alias analysis. Excepted are registers that
  hold the same named value (`ret(0x401000)`), pointers with a different
  value on each path, and an unknown index into a table (`table[eax]`).
- Exception handlers that IDA made functions of their own (`catch`,
  `__finally`), and `__SEH_prolog4`, write to the frame of the function they
  belong to unseen.
- Global and heap memory is assumed to survive a call. Treating every call
  as clobbering it would make nearly every global `Unknown`.
- Static bytes of a writable global are reported if no write to it is found
  in the function, although other functions may write it before. Pointers
  loaded from such a global are followed on the same basis. The value is a
  `MemoryRef`, or a `Concrete` whose `from_memory` is set.
- A register subtracted from the stack pointer (`sub esp, eax`) is taken to
  hold a size, so the stack pointer moves down.
- For arguments of **unknown width**, a write to only the first bytes of an
  argument slot (`mov dword ptr [rsp+20h], 5`) is taken to be the whole
  argument. The remaining bytes count as padding unless another write
  supplies them for the same call.

### Optional call-site evidence and alternatives (0.2.0)

`extract_call` validates one transfer and its target without scanning xrefs.
`extract_calls` enumerates known references and excludes decoded conditional
jumps. Both share a convention, slot layout and query plan per target.
Tracing is opt-in for both queries. A fresh `core.evidence.TraceRecorder`
per argument records the convention, slot, definitions, reads, assumptions,
stopping points and any secondary engine or post-processing events. Only an
immutable snapshot is attached to the result.

The primary backward walk uses the usual join. When it cannot resolve an
argument and it observed a choice, the recorder explores alternatives breadth
first. Each replay starts with fresh query state and pins selected incoming
edges or conditional-move operands consistently across recursive lookups.
Recomputing the entire slot preserves downstream slicing, arithmetic and
dereferences. A divergent store address that could alias the target blocks
the primary read, even when a different branch has no address definition.
Missing predecessors stop the query. Cached strongly connected components
prevent pinning one choice for every iteration of a loop.

Candidate equality follows the value lattice. Definition addresses are
merged for agreeing alternatives. Every run obeys the normal walk budgets.
At most `min(64, 4 * max_candidates)` extra walks are attempted per argument.
Evidence storage and candidate count have separate limits. The trace flags
distinguish lost evidence from incomplete alternatives. The model does not
solve branch predicates. Candidate paths may be infeasible. Replays do not
run post-processors or Hex-Rays and never select the authoritative value.

For examples, see [the manual](user_manual.md#312-review-a-single-call-and-export-evidence)
and [the benchmark guide](../benchmarks/README.md). Report export is
described in §11.

## 7. Forward resolution — intra-function value tracking (3.3)

### Two questions at the same instruction

Both queries observe the state **immediately before** `target_ea`.
`resolve_argument_at` reads the current value of the argument's original
entry location. `track_argument` returns that same answer in
`ArgumentTrackingResult.value` along with the entry layout, surviving
copies, derived values and observed accesses. For example, after
`mov rbx, rcx` and `xor ecx, ecx` on Microsoft x64, argument zero's entry
register holds zero. The original argument survives in RBX. A subsequent
`lea rax, [rbx+16]` adds a derived value in RAX.

`ForwardSymbolicEngine.resolve_at` seeds one `ArgumentValue` in the
register view or entry stack cell specified by `EntrySlot` (§8). Other
locations start unknown. Only the tracking query requests a
`TrackingHistory` from `core/tracking.py`. Keeping this history outside
`AbstractState` prevents the event log from affecting convergence.
Function summaries (§13) use the same fixed-point iteration with all
known entry slots seeded at once and no observation address.

### Transfers and joins

- Register operations delegate to `Locator.apply_forward`. Ordinary
  moves and exchanges can propagate copies. Immediate `add` and `sub`,
  and `lea` with a base and constant displacement, preserve a relation
  to the argument. Constant displacements combine modulo the operand
  width. Cancelling adjustments can recover the original value.
- Slices, sign extension and zero extension retain their source view.
  The engine can track the two byte registers AL and AH independently
  even when the rest of their parent register is unknown.
  For a 64-bit argument in RDI, `mov eax, edi` produces a derived value
  in RAX. Conversely, widening a narrow argument may preserve an exact
  copy in the low bits of the wider result. The symbolic expression
  depth is bounded to limit growth along long instruction sequences.
- `FrameModel` maps stack operands to a space and offset (§6). A store
  via EBP and reload via ESP can name the same cell. Overlapping writes
  invalidate affected cells. Calls can destroy volatile registers and
  modify stack cells whose addresses escaped. A stack argument needs a
  successful stack scan. If the scan fails, a register query can still
  return register facts with `stack_complete=False`.
- Unmodeled writes invalidate affected locations. The adapter supplies
  `implicit_reg_writes` for instructions such as `mul` that can overwrite
  registers absent from the operand list.
- A control-flow merge retains facts common to incoming states. Register
  views can agree on a narrower range despite differences in higher bits.
  A copy on just one incoming path does not establish a live location
  at the merge. Conditional moves join the possible results.

The worklist visits blocks reachable from entry that can reach the target.
The engine snapshots the state before the target instruction. It runs
the remainder of the target block only if control can return to the
target on a later iteration.
Repeated changes to a block's input trigger widening of unstable locations
to `Unknown(LOOP_NON_CONVERGENT)`. The instruction budget is 50 times
`max_steps` (10,000 by default). An exhausted walk returns a failure and
publishes no partial history. A completed walk can still have an
`Unknown` entry value and known copies elsewhere.

### Reading the tracking result

| Field | Meaning |
|---|---|
| `entry`, `value` | Location on entry and the current contents of that location at the target |
| `live_locations` | Register views and stack cells proven to contain an exact copy at the target |
| `derived_values` | Locations holding expressions derived from the argument at the target |
| `definitions` | Writes that propagate a copy or derivative, excluding the initial seed |
| `uses` | Observed operand reads and uses as a base or index register |
| `last_uses`, `last_use` | Final observed use addresses, and the unique address when all considered paths agree |
| `failure`, `stack_complete` | A query-wide failure if present, and availability of the stack model |

A `TrackedLocation` carries a byte width and either a parent register
with a bit offset or a stack space with an offset. Only the `stack`
space uses the original entry SP as its origin. An `ArgumentAccess`
adds the instruction address, mnemonic, operand index when available,
and role (`read`, `base`, `index` or `write`). Reads use the state before
the instruction, writes use the resulting value. Zeroing an entire
register with `xor reg, reg` consumes no prior argument value.

Each block's latest simulation replaces its previous events. The log can
include uses observed in separate branches even if their copies disappear
at a merge. A reverse CFG walk finds the last observed reads leading to
the target. If one branch bypasses all reads, `last_use` remains `None`
even when `last_uses` contains just one address.

This history covers only reads the engine can attribute to the argument.
For example, if just one branch leaves a copy in EAX, a later read of EAX
after the merge cannot be attributed to the argument and is omitted.
The engine does not prove branch feasibility or infer implicit argument
consumption by another function. The result's `to_dict`, `to_json` and
`export_json` methods preserve the distinction between these observations
and the locations still known at the target.

The adapter reconstructs the base and scaled index from x86 SIB bytes
in `adapters.ida_operand_decode`. For example, reading `[rsi+rdi*8]` can
use RSI as a base and RDI as an index. It gives no reason to label the
loaded bytes as a copy of either register. Scalar memory tracking covers
modeled stack cells. A pointer can remain unchanged while a loop modifies
its buffer. The engine makes no claim about the resulting buffer contents.

## 8. Calling conventions (`conventions/`)

`CallingConvention.slots(num_args, port) -> list[ArgSlot]` maps an argument
index to *where its value lives* (`SlotKind.REGISTER` / `STACK_PUSH` /
`STACK_OFFSET`) — resolving that location to a value is the resolver's job,
keeping conventions pure declarative data.

- **`templates.py`** — `CDECL`, `STDCALL`, `FASTCALL`, `THISCALL`, `MS_X64`,
  `SYSV_X64`, each a small declarative `RegisterThenStackConvention` table.
- **`inference.py`** — if IDA already has a recognized prototype
  (`ida_typeinf.func_type_data_t`/`argloc_t`), `infer()` builds a
  `PrototypeConvention` directly from IDA's own per-argument
  `ALOC_REG1`/`ALOC_STACK` locations — correctly handling mixed
  register+stack conventions (including x86-64, where the ABI isn't
  encoded in `callcnv_t` itself) with no template guessing at all. The
  argument count comes from the prototype, so an argument IDA cannot place
  in one location (a struct spread over registers, a 64-bit value in
  `edx:eax`) is `Unknown` without shifting the ones after it.
- **`custom_builder.py`** — `ConventionBuilder().reg(0,"rcx").stack_offset(1,0x28).build()`
  for ad hoc conventions, purely declaratively. Declaring an index twice
  replaces the earlier location.

Without a prototype, `IdaPort.default_convention()` decides: cdecl for
32-bit databases, Microsoft x64 for a 64-bit PE, System V for a 64-bit ELF
or Mach-O. For any other 64-bit file there is no safe default, and
`ParamExtractor` raises a `ConventionError` asking for one.

A prototype without arguments (`int __fastcall f()`) still names the
convention, which is used if the caller passes `num_args`.

Calls through a jump stub (an import's, an incremental linker's) are calls
of the function behind it. `extract_calls` lists the callers of the stubs
that `IdaPort.stubs_of` reports, and the stub's own jump only if nobody
calls that particular stub. Suppressing jumps per stub preserves independent
uncalled entries. Tail jumps back to the caller through a stub are loops.
An ordinary recursive call is still a call. Empty exit blocks in IDA's
flow chart describe destinations outside the body and do not add incoming
paths to the caller.

Slots describe the stack as a `call` finds it. A tail call (`jmp target`)
runs with the return address already on top of the stack, so
`ParamExtractor` reads every stack slot one position further up there.

### Callee-entry layouts

`ParamExtractor.entry_layout(func_ea, convention=None, num_args=None)`
resolves the convention and validates its `entry_slots(num_args, port)`
mapping. The returned tuple contains one `EntrySlot` or `None` per
argument. An entry slot specifies the argument index, byte width and
either a register or a byte offset from SP before the first
callee instruction. A near call places the return address at offset zero.
The standard templates add one pointer width to the caller-side argument
offset. The following offsets assume ordinary integer or pointer arguments
and zero-based argument indices.

| Convention | First stack argument | Offset at call | Offset on entry |
|---|---:|---:|---:|
| x86 cdecl / stdcall | 0 | 0 | 4 |
| x86 fastcall | 2 | 0 | 4 |
| x86 thiscall | 1 | 0 | 4 |
| Microsoft x64 | 4 | 0x20 | 0x28 |
| System V AMD64 | 6 | 0 | 8 |
| AAPCS64 integer subset | 8 | 0 | 8 |

The Microsoft x64 caller reserves 32 bytes of home space before the
first stack argument. A typed argument may occupy only part of a slot.
Prototype inference uses IDA's per-argument locations and widths when
available. Missing, split or conflicting locations remain unseeded.
An uncertain entry layout yields `Unknown(UNSUPPORTED_OPERAND_SHAPE)`.

Custom conventions can give `stack_offset` or `stack_push` an explicit
`entry_stack_offset` and `size`. For instance,
`stack_offset(0, 0x20, entry_stack_offset=0x28, size=4)` describes four
bytes at entry SP + 0x28. An extension implementing only `slots` can
continue to describe call-site locations. Its stack parameters require
an explicit entry offset or an ABI-specific mapping for forward queries.

## 9. Post-processing and type specs (3.2)

`postproc.base.PostProcessor`/`PostProcessorChain` transform a raw resolved
value — built-ins (`postproc/builtins.py`) cover C-string and UTF-16-string
dereference, hex formatting, integer cast, and fixed-offset struct field
access. `typespec.argtype.ArgTypeSpec` binds a chain to an argument index;
`postproc.registry` lets custom post-processors (e.g. a project-specific
decryption routine) register by name for use from declarative config
(`config/schema.py`). A chain short-circuits on an already-`Unknown` input
and never raises past `run()` — a failing step logs and degrades to
`Unknown`.

## 10. Hex-Rays: optional, never primary (`adapters/hexrays_backend.py`)

`ida_hexrays` requires a separately-licensed decompiler per architecture
and is not guaranteed present, so it is never a hard dependency and never
the default engine — making it primary would silently break the "cover
every x86/x86-64 instruction form" requirement on any install without a
license for the target architecture, and its own constant-propagation
passes can obscure the exact raw-instruction provenance (dereferenced value
vs. address, exact form used) the framework's contract promises.

`HexraysBackend.resolve_call_args` reads microcode (`mba_t` and
`mcallinfo_t.args`). In fallback mode, `ParamExtractor(use_hexrays_fallback=True)`
only substitutes unknowns and marks them with `source="hexrays_fallback"`.
In compare mode the extractor checks all argument positions (§14).
Arguments are matched by register or stack offset, not by index: the
decompiler may know of a `this` that the convention in use does not have.
Reading a writable global returns `Unknown(MUTATED_MEMORY_CONTENT)`.
Its address is a `POINTER`. Availability is probed defensively
(`ida_hexrays.init_hexrays_plugin()` inside a `try/except`), so its absence
never affects the raw path. Forward (3.3) cross-checking via microcode is a
documented extension point, not implemented — reproducing the forward
engine's fixpoint semantics against `mba_t` block structures is
substantial additional surface for a secondary backend that the primary,
fully-implemented raw `ForwardSymbolicEngine` already covers.

## 11. Batch analysis and reports (0.4.0)

### Scheduling, cancellation and failures

`start_batch` builds a `BatchJob` in request order. Integer targets share
the caller's defaults. Each `BatchTarget` supplies its own configuration.
Identical requests for an address collapse into one. Conflicting requests
raise before analysis begins.

One `step()` prepares a target or processes one reference. Preparation
builds a shared call plan and sorts the distinct references. A decoded
conditional branch or conflicting direct target is skipped. Undecodable
references stay visible for diagnostics. `BatchProgress` counts processed
references and completed calls separately.

`extract_batch` runs the job synchronously. `run()` checks for cancellation
and delivers progress between steps on the calling thread. A long call
can delay the next check. Callback exceptions propagate. Cancellation
retains completed calls, marks the interrupted report and discards any
in-flight site. A change to the database revision (§4) or registry
generation during the job stops it with a failure to avoid combining
answers from different revisions.

An argument can be `Unknown` in a completed call. Unexpected extraction
failures are contained per site. A failed target setup produces a
`BatchFailure` and the batch continues. The single-target `extract_calls`
uses the same scheduler but propagates setup errors. A `BatchReport`
records the requested targets, per-target reports, failures and
cancellation status. Its `complete` flag describes coverage of the
request, independent of how many values resolved.

### Querying a snapshot

`api.analysis.ReportQueries` operates on `ExtractionReport` and
`BatchReport` without consulting IDA. Filters combine site conditions
with argument predicates that must all match one argument. Matching
sites keep all their arguments. Filtering and deduplication preserve
target boundaries, order, failures and cancellation metadata.

- Statistics count observed sites in the selection. All concrete values
  give a fully resolved site, all unknown values give an unresolved site,
  and zero arguments have a separate count. Other sites are partially
  resolved. Symbolic expressions count as known for `filter_known`.
  Value categories and failure reasons are counted per argument.
- Value queries default to processed results and accept `raw=True`.
  They follow `MemoryRef` to its contents. Grouping retains the first
  occurrence of each distinct value and its contributing sites.
  Deduplication keeps the first matching argument list per target and
  leaves empty sites and sites with unknowns intact.
- `diff` aligns sites by target and call address and rejects ambiguous
  duplicate keys. It compares caller, annotations, sources, raw and
  processed values including read addresses, ignoring optional traces.
  Filtering and incomplete coverage can also explain added or missing sites.

### Export

`api.reporting` encodes explicit public fields using JSON schema version 1.
`api.exports` uses the same validation for CSV and static HTML. CSV has
one row per argument and separate records for empty calls, empty targets
and incomplete work. It prefixes formula-like cells with an apostrophe.
HTML escapes text, summarizes the selection and exposes
evidence in expandable sections. All formats write a temporary file in
the destination directory and replace the destination only after the
file closes successfully.

## 12. Native IDA plugin

The entry point loads `ui.plugin.AnalysisPlugin`. Disassembly actions use
`ui.dialogs` for query options. Single-call, tracking and interprocedural queries run
directly. For caller lists and multiple targets an IDA timer advances
`BatchJob` in short intervals, checks the wait box for cancellation and
returns control to the event loop. All database access stays on the IDA
thread.

`ui.models` maps snapshots to native chooser rows. The results window
shows raw and processed values. Separate views link calls, candidate
origins, evidence, reads and writes to addresses. Revision checks block
stale jumps, exports and reruns. Comment previews leave the IDB untouched.
Tracking, function summaries, argument origins and returns each have a
separate chooser with JSON export. Call statistics and exports
use the plugin's current report selection. IDA's
own quick filter affects only the visible rows. Closing the database
stops pending work, closes tables and releases the extractor.

## 13. Bounded interprocedural analysis (0.5.0)

### Query lifetime and layouts

`summarize_function`, `trace_origin` and `trace_return` each create an
`AnalysisSession`. It copies the supplied mapping from function entry
addresses to `FunctionSpec` objects and memoizes layouts, caller references
and function summaries for that query. Explicit query options override
the corresponding fields for the initial target only. Other functions
keep their own signatures. Missing fields can come from IDA prototypes
and platform defaults. A change to the analysis revision during a query
invalidates the result with `ANALYSIS_CHANGED`.

The return width is measured in bytes. An explicit width takes precedence
over a declared prototype. Without either, the analysis assumes a
machine-word result. Scalar returns use the low 1, 2, 4 or 8 bytes of the
integer return register, up to the machine word size. A void declaration
or a wider result such as x86 EDX:EAX yields `Unknown`. This prevents a
leftover EAX value from standing in for the declared result.

### Function-local facts

The summary walk visits reachable blocks using the register and stack
model from §7. It observes each outgoing argument before the call applies
its clobbers. An incomplete argument layout cannot bound the memory
available to the callee, so the walk drops potentially stale stack values.
A tail jump keeps the original return address on the stack,
so reading its outgoing stack slots skips one extra machine word. The
walk gives each supported call result its own identity and merges return
values across exits. A missing layout is recorded in `layout_failure`
and may leave independent facts available. A failed walk records
`failure` and discards unfinished observations.

Each `ValueRelation` describes a local value or a dependence on one
entry argument or one earlier call result. It records widths, slices,
constant adjustments and extensions as structured operations.
`ValueRelation.apply` replays them on a supplied value. Display strings
such as `arg1` play no role in substitution.

`CallRelation.forwarding` lists unchanged source and destination index
pairs. Wrapper detection recognizes a single straight-line transfer
with forwarded inputs or constants and a forwarded scalar result.
A pure direct jump can identify its destination even with missing type
information. `modified_arguments` records observed writes to incoming
stack slots or through addresses derived from inputs. `unknown_effects`
flags possible additional effects, including calls. These fields describe
local observations and cannot establish purity across the call graph.

### Binding one invocation

`trace_origin` starts with the requested actual argument at depth zero.
An unbound entry argument expands to direct callers verified against the
decoded instructions. `caller_chain` can constrain that expansion to a
sequence of call-site addresses, nearest caller first. A return dependency
enters the callee and remembers the specific call site on the current
path. If the callee returns an input, the trace substitutes the argument
from that saved call site without enumerating other callers or charging
another depth step. `trace_return` begins with such a binding at depth one.

For example, the x86 fixture's `reorder(a, b)` returns
`first_of_three(b, 53, a)`. The first argument of the inner call has
candidates 22 and 44 across the two callers. The second argument is
always 53 and needs no caller expansion. Tracing the return of the
particular call `reorder(11, 22)` yields only 22. The same summary can
serve both callers because only the path carries the binding.

### Limits and interpretation

By default a trace allows depth 3, 64 paths and 128 function summaries.
The analysis also limits instruction visits, expressions, call sites,
alias checks and reference validation. IDA may still enumerate the full
set of references or load a complete flow chart before these checks.
Exhausting a budget produces `BUDGET_EXCEEDED` and sets
`truncated`. Recursion can stop a path with `LOOP_NON_CONVERGENT`.
Indirect transfers, unsupported scalar expressions and missing caller
information can also leave a trace incomplete.

`OriginPath.steps` run from query to source. Each step records the local
relation before substitution. `arg_index=None` denotes a return. The path
value includes all substitutions in source-to-query order. The result
retains distinct known `candidates` even when some paths are unresolved.
`complete` means all paths in the selected direct-call model resolved.
Known paths can disagree, yielding `Unknown(DIVERGENT_PATHS)` with
`complete=True`. Only `is_unique` certifies a single known answer within
that model.

## 14. Argument interpretation and verification (0.6.0)

The call plan separates three decisions.

1. **Locate and recover.** A prototype or custom convention specifies where each argument resides. `core.argument_slots` assembles register and stack fragments by logical byte offset under one search budget. It rejects gaps, overlapping sources and missing fragments. Floating locations decode finite 4- and 8-byte IEEE 754 values. `locators.vector_locators` handles supported scalar moves and zero idioms. Partial results cannot stand in for an entire scalar. Entry tracking and interprocedural analysis do not infer split or floating-point inputs.
2. **Compare and select.** Recover all instruction values before decompilation. A single backend request can supply positions for the whole call. In compare mode `api.comparison.EngineComparison` records both inputs before interpretation, independently of tracing. Comparison unwraps reads for equality while preserving addresses for inspection. Integer and pointer literals can agree. A difference in the sign of floating zero is observable. A substitution must fit the slot. When independent known results conflict, the chosen value is `Unknown(ENGINE_CONFLICT)`. The extractor skips that argument's processors. Reports filter and count the five outcomes and carry both inputs through serialization and diffing.
3. **Interpret.** Every processor that opts into context sees the same tuple of selected inputs for this call. A length can refer to a later argument without depending on display formatting or interpretation order. `typespec.data` defines immutable layouts and aggregates. `postproc.typed` bounds reads, nesting and element counts and rejects incomplete layouts. `adapters.ida_decl` converts supported local declarations, including actual field offsets and padding. Reads are static observations. The interpreter never asserts that a pointed-to object was immutable at runtime.

See the [ABI guide](abi.md), [type guide](types.md) and [comparison reference](user_manual.md#317-types-and-engine-comparison) for concrete examples.

## 15. Stable analysis interfaces (1.0.0)

The [public API contract](compatibility.md) covers names at the root and in
`idanalysister.extensions`. Python interfaces and serialized reports have
independent versions. Tests freeze callable shapes, enum names, an example
result and the ordered CSV columns. Capability checks import IDA modules
only when called. Probing a decompiler is a separate opt-in operation.

An [extension registry](extensions.md) is an immutable declaration snapshot.
Installing or removing a pack produces a new snapshot. Each extractor builds
its own locator dispatch table, and configuration uses the same factories.
Configuration can select registered names. Only Python callers can install code.

The [evidence policy](user_manual.md#318-evidence-and-analysis-policies) has
two decision points. First, strict queries reject unverified raw answers
before assembling the tuple of sibling inputs. Then each interpretation
can introduce assumptions of its own. A static read may leave a proven
pointer in place while withholding the interpreted bytes. The trace keeps
the original candidates. Comparison conflicts retain both inputs. A missing
trace cannot confer proof. The native review list, filters, counts and
exports use the same argument classification.

## 16. Processor backends and review state in 2.0

### Separate observations

The instruction adapter exposes architecture as well as pointer width. Legacy adapters with only bitness retain the x86 interpretation. `core.architecture` separates the x86 stack return slot from the AArch64 link register. The [AArch64 adapter](aarch64.md) normalizes register views, immediates, direct and indirect branches and supported scalar and pair transfers. Unknown write extent invalidates facts that might overlap. Processor-specific decoding stays outside the generic query and reporting code.

The default single-site API returns a call. `extract_call_report` wraps the same calculation in a restricted, single-site scope. A target query records its enumerated scope, selected convention, policy and bounded settings. [Evidence comparison](review.md) tracks values and the supporting observations separately. The comparison ignores trace order, repeated visits and timing. Selected subsets retain their limitations. Checkpoints can reuse a completed prefix only after checking the live environment, site and any changed dependencies.

### Bounded queries

- [Joint paths](paths.md) enumerate common incoming routes and conditional instruction choices. They retain definitions and branch decisions for the full tuple. Unsupported conditions and budget limits remain in the result.
- [Return substitution](returns.md) binds scalar inputs to one invocation at a time before engine comparison. It does not execute instructions from the database. Preserve the symbolic expression and the failure when a contract is incomplete.
- [Object memory](memory.md) replays byte ranges, invalidates possible aliases and distinguishes initialization, observed writes and declared call effects. The ordinary type processor reads a static snapshot. Choose object replay to ask about a possible intervening modification.
- [Call discovery](discovery.md) starts at the caller, retaining each target's own signature and the unresolved routes. Normal incoming-reference queries do not silently expand to speculative edges.

### Review and persistence

[ReviewSession](review.md) stores immutable report snapshots and explicit selection data. Notes are linked to the snapshot they describe. Derived review status checks settings, evidence, module identity and relative addresses. [Cross-build matching](builds.md) automatically projects same-image addresses. For different binaries, at least two hints must agree for a proposal. Only a one-to-one accepted mapping is eligible for an explicit note transfer. Imported notes require review.

The local reader accepts only data and named types. [Portable configuration](migration.md) uses built-ins or an explicitly supplied extension registry. Session and configuration version 2 coexist with call schema 1. Sharing builds a new allowlisted projection, so unknown raw fields and extensions cannot flow through by default. Raw reports, checkpoints and sessions are private outputs. All desktop file choices and IDB calls stay on the UI thread.

## 17. Testing strategy

- [Accuracy evaluation](../benchmarks/README.md) uses an independent integer oracle and stable sample identifiers. Synthetic cases run offline. A separate C corpus exercises compiler, bitness and profile combinations in IDA. Missing builds stay visible in the denominator. A baseline comparison checks individual cases to detect a lost candidate or a newly incorrect constant even when totals improve.
- Real IDA fixtures cover mixed locations, low scalar lanes, local type layouts and decompiler constants. Adapter tests isolate unavailable licenses and malformed results. UI tests simulate the form, chooser and timer APIs.

- [Native timing](../benchmarks/README.md#native-ida-latency) validates every
  timed answer on fixed x86 and x64 cases and excludes fixture setup.
- **`tests/unit/`** (no IDA required) — every locator, the backward/forward
  engines' merge/widening/budget semantics, convention templates/inference/
  builder, post-processor chaining and end-to-end `ParamExtractor` scenarios
  against `FakeIdaPort`. A Hypothesis test feeds randomized instruction
  sequences through the call-site API to check failure containment.
  Tests also cover report queries, failed exports,
  cancellation and UI callbacks with stand-ins for IDA.
- **`tests/integration/`** (`pytest -m requires_ida`, needs a local IDA Pro +
  idalib installation) — hand-written NASM fixtures, analyzed headlessly via
  `idapro.open_database` and validated against the real `IdaPortImpl`.
  `probe.asm` covers the basic
  argument forms and the decrypt-loop scenario. `callsites32.asm`,
  `callsites64.asm`, `forward32.asm` and `shellcode32.asm` hold one small
  function per regression: each is a shape that once produced a wrong
  value, next to a similar one that must keep resolving. `tracking32.asm`
  and `tracking64.asm` check entry layouts, copies, arithmetic, merged
  paths and actual use addresses at a designated observation call.
  `interproc32.asm` and `interproc64.asm` cover wrapper calls, tail jumps,
  scalar return widths, stack arguments, caller isolation, recursive
  edges, query limits and edits between queries.
  `test_batch.py` checks batch exports, edits to instruction bytes and
  references, plugin loading and native form compilation. Headless tests
  cannot exercise interactive rendering. Tests marked `requires_hexrays`
  also need a decompiler license.
- `workflow64.asm` exercises common paths, scalar substitution, overlapping writes, indirect targets, restart and saved history. `arguments_a64.S` covers AAPCS64 registers and stack positions, narrow and paired memory operations, returns and control transfers on real idalib. [Benchmark results](../benchmarks/README.md) separate synthetic cases, shared-source compiler variants and a second source family.
