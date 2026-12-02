# Meta-lang Bootstrap & Progressive Full-Coverage Guide (yakyu-chat)

Use this guide when initializing `mela` in an **existing (brownfield) repository** and systematically expanding coverage until **every production implementation module and symbol is governed by `mela`**.

## Core Principle: Mandatory Full Implementation Coverage via Progressive Rollout

**Coverage MUST converge to 100% of production implementation code—never treat partial adoption as an acceptable final state.** Progressive rollout exists solely to pace onboarding cleanly (subsystem by subsystem, or alongside feature/bugfix work) without stalling delivery—not to leave real implementation files permanently untracked.

- **Prefer whole-repo scanning + `.melaignore` over manual `[project] include` allowlists**: Exclude non-implementation noise (`vendor/`, `dist/`, generated code, build outputs, snapshots/fixtures) in `.melaignore` or `[project] exclude`, leaving `[project] include` empty so every new or existing implementation file automatically appears in `mela status --untracked` and `mela impact`.
- Reserve `@scope.ignore-file` / `@scope.ignore` strictly for rare, justified non-implementation exemptions.

## Step-by-Step Progressive Onboarding Workflow

### Step 1: Initialize Whole-Repo Scanning & Exclude Non-Implementation Noise
1. If `.mela/` is not initialized yet, initialize with `.melaignore` patterns for non-implementation directories (avoid restricting `[project] include` to a manual allowlist):
   `mela init --ignore vendor/ --ignore dist/ --ignore generated/`
2. Run `mela status --summary` for a directory-level coverage map and `mela status --untracked <dir>` to inventory every unannotated implementation file and public symbol in the next subsystem—this is your mandatory coverage backlog.
3. Put only generated files, vendor directories, build artifacts, and test fixtures in `.melaignore` (gitignore syntax) or `[project] exclude`. Keep `[scope] require_fn_scope = "none"` while draining the backlog progressively, then tighten to `"public"` once untracked implementation count reaches zero.

### Step 2: Anchor High-Level Architecture First (Top-Down)
1. Read the core entry points and domain modules to understand the *actual* architecture, invariants, and boundaries.
2. Create or annotate a concise `DESIGN.md` (using `<!-- @scope.begin spec.<area> kind=spec --> ... <!-- @scope.end -->`) capturing **verifiable invariants, fail-closed rules, ownership boundaries, and key contracts/budgets** (keep volatile implementation details inside each module's own Scope Intent).
3. Run `mela hash --write` so high-level Spec hashes are generated immediately.

### Step 3: Drain Untracked Implementation Progressively with Zero Hash Churn
Work through the `mela status --untracked` backlog **subsystem by subsystem until 0 implementation modules remain untracked** (and whenever you edit or inspect any untracked implementation file, onboard it in the same pass). Because **adding a new `@ref` line changes a Scope's `ScopeHash`, whereas replacing `pending` with `sha256:...` on an existing `@ref` line NEVER changes the caller's `ScopeHash`**, follow either zero-churn pattern:
1. **Single-Pass `pending` Batching (Fastest for Multi-File / Cyclic Subsystems)**:
   - Write all `@scope` / `@scope.file`, `@hash pending`, `@implements spec.<area> <spec_hash>`, `Intent`, and every cross-scope `@ref [default] <target> pending` line up front across the current batch of implementation files.
   - Place `@scope` blocks **above** any existing JSDoc (`/** ... */`), `rustdoc` (`///`), or Go doc comments (leave a blank line before Go doc comments so `gofmt` never rewrites them; `mela` binds across blank lines and doc comments automatically).
   - Run `mela hash --write` once: every Scope immediately gets its **final** `ScopeHash`, and `mela` prints every `pending` reference with its exact `line N:` and `target is now sha256:...` hash so you can fill them in one pass without re-hashing.
2. **Leaf-First Rollout**:
   - Alternatively, annotate leaf/utility implementation Scopes first (including all of *their* outgoing `@ref` lines) -> run `mela hash --write` -> annotate upper callers with those final hashes -> run `mela hash --write`, repeating batch by batch until `mela status --untracked` reaches zero remaining implementation modules.

### Step 4: Verify, Audit Impact & Make `mela` Your Default Agent Loop
1. Run `mela check --strict` and resolve any missing/mismatched hashes (add `@ref` for every true cross-scope dependency; use `@ref.ignore <sym_or_scope> : <reason>` only for verified non-dependencies).
2. Run `mela status --summary`, `mela status --untracked <dir>`, `mela impact`, `mela context --depth 2`, and `mela graph -i` after each pass to verify coverage progress and architectural clarity.
3. Use `mela` actively on every subsequent task: `mela context`, `mela graph -i`, `mela search [--text]`, `mela inspect/show [--code --with-deps --with-callers]`, and `mela impact` — following `.mela/prompt.md` (`mela prompt`) so 100% of production implementations stay covered.
