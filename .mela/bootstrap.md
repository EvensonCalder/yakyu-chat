# Meta-lang Bootstrap & Progressive Full-Coverage Guide (yakyu-chat)

Use this guide when initializing `mela` in an **existing (brownfield) repository** and systematically expanding coverage until **every production implementation module and symbol is governed by `mela`**.

## Core Principle: Progressive Rollout Toward Full Implementation Coverage

**The goal is complete `mela` coverage across all implementation code—not leaving most of the codebase permanently untracked.** Roll out annotations **progressively** (layer by layer, module by module, or alongside feature/bugfix work) so each pass stays clean, accurate, and verifiable without stalling delivery. Reserve `.melaignore`, `[project] exclude`, and `@scope.ignore*` strictly for non-implementation artifacts (generated code, vendor/third-party trees, build outputs, snapshots/fixtures), not for skipping real implementation files.

## Step-by-Step Progressive Onboarding Workflow

### Step 1: Initialize & Exclude Non-Implementation Noise
1. If `.mela/` is not initialized yet, initialize with ignore patterns for non-implementation directories in one command, e.g.:
   `mela init --ignore vendor/ --ignore dist/ --ignore generated/`
2. Run `mela status --untracked` to inventory all unannotated implementation files and public symbols across the repository—this is your progressive coverage backlog.
3. Put only generated files, vendor directories, build artifacts, and fixtures in `.melaignore` (gitignore syntax) or `[project] exclude`. Keep `[scope] require_fn_scope = "none"` while onboarding progressively, then tighten to `"public"` once your implementation backlog is cleared.

### Step 2: Anchor High-Level Architecture First (Top-Down)
1. Read the core entry points and domain modules to understand the *actual* architecture, invariants, and boundaries.
2. Create or annotate a concise `DESIGN.md` (using `<!-- @scope.begin spec.<area> kind=spec --> ... <!-- @scope.end -->`) capturing the system's domain contracts and invariants.
3. Run `mela hash --write` so high-level Spec hashes are generated immediately.

### Step 3: Onboard Implementation Modules Progressively with Zero Hash Churn
Work through the `mela status --untracked` backlog **module by module** (and whenever you modify or investigate any untracked implementation file, annotate it in the same pass). Because **adding a new `@ref` line changes a Scope's `ScopeHash`, whereas replacing `pending` with `sha256:...` on an existing `@ref` line NEVER changes the caller's `ScopeHash`**, follow either zero-churn pattern:
1. **Single-Pass `pending` Batching (Fastest for Multi-File / Cyclic Subsystems)**:
   - Write all `@scope` / `@scope.file`, `@hash pending`, `@implements spec.<area> <spec_hash>`, `Intent`, and every cross-scope `@ref [default] <target> pending` line up front across the current batch of implementation files.
   - Place `@scope` blocks **above** any existing JSDoc (`/** ... */`), `rustdoc` (`///`), or Go doc comments (leave a blank line before Go doc comments so `gofmt` never rewrites them; `mela` binds across blank lines and doc comments automatically).
   - Run `mela hash --write` once: every Scope immediately gets its **final** `ScopeHash`, and `mela` prints every `pending` reference with its exact `line N:` and `target is now sha256:...` hash so you can fill them in one pass without re-hashing.
2. **Leaf-First Rollout**:
   - Alternatively, annotate leaf/utility implementation Scopes first (including all of *their* outgoing `@ref` lines) -> run `mela hash --write` -> annotate upper callers with those final hashes -> run `mela hash --write`, repeating batch by batch until `mela status --untracked` reaches zero remaining implementation modules.

### Step 4: Verify, Audit Coverage & Make `mela` Your Default Agent Loop
1. Run `mela check --strict` and resolve any missing/mismatched hashes (add `@ref` for every true cross-scope dependency; use `@ref.ignore <sym_or_scope> : <reason>` only for verified non-dependencies).
2. Run `mela status --untracked`, `mela context --depth 2`, and `mela graph -i` after each rollout pass to track remaining implementation coverage and verify architectural clarity.
3. Use `mela` actively on every subsequent task—start exploration with `mela context`, `mela graph -i`, `mela search`, and `mela inspect` before broad `grep`/full-file reads, and follow `.mela/prompt.md` (`mela prompt`) to keep every new or touched implementation covered.
