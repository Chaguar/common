# Maintainability pass

Read this for the maintainability pass (Review Process, step 3). The checklists in
`SKILL.md` judge each added line against a local rule. The probes here judge what a
line *does to the codebase*: where a fix belongs, what a deletion lost, and whether a
line or test changes anything at all. A line can pass every checklist rule and
still fail every probe.

These findings carry as much weight as correctness findings. Most defects that review
catches don't change behavior; they make the next change harder. A PR that works but
leaves the code harder to follow costs every later change, so review as the person who
will maintain this code for years.

**This is a fork of Hyperledger Fabric.** Weigh every probe against the Fabric-Provenance
Check in `SKILL.md`. A shorter or flatter rewrite of *ported* code is not a finding by
itself: it makes future re-syncs with Fabric harder. Apply probe 0 to code the PR writes
or substantially rewrites, not to ported lines it only touches. The other probes apply
everywhere, since a trap, a dead line, or a test that cannot fail is a defect whoever
wrote it.

Run every probe on every PR that changes code. Each probe names the input it needs.
Record each probe's result in the review document's **Design and Maintainability**
section, including "nothing found".

## Inputs

- The diff, read in both directions: added lines **and** removed lines.
- The base version of every changed file (`git show <base>:<path>`), not only the hunks.
  `<base>` is `git merge-base <base-branch> <head>`, not the base branch's current tip.
  A later tip would mix other merged PRs into the diff.
- A checkout of the PR head, so you can run tests on head and on base.

Do not use the correctness analysis as input. A "✅ Correct" verdict answers whether
the code works. These probes ask whether it should exist in this form.

## The probes

### 0. Shape: can this be shorter and flatter?

For each function the PR adds or substantially rewrites, ask whether a plainer structure
exists: fewer nesting levels, fewer lines, fewer flags. Use the moves in the development
skill's "Shape pass" (`.claude/skills/development/SKILL.md`), in that order.

- Report a finding only with the rewritten code in hand. Post it as a `suggestion` block
  when it fits in the diff hunk, or in `<details>` when it doesn't.
- The lint limits (`gocognit` 15, `maintidx`, `revive` nesting) are ceilings, not
  targets. Code under them can still be a finding.
- Look at the whole function, not only the added lines. When new lines deepen an
  already nested function, the finding is the function — unless it is ported Fabric
  code, where the finding is only the new lines.

### 1. Root cause: is this the place where the problem lives?

For each fix, name the function where the bug actually lives, then grep every caller
of that function.

- The PR changes one caller while the faulty function serves others. That is a
  finding, even if this caller is now correct.
- The PR bypasses a helper, or adds a comment explaining why it can't use one. That
  helper is a trap. The finding is the trap; ask for the helper to be fixed or renamed.
- **A comment that explains a workaround is not a fix.** Never suggest "add a comment
  explaining why" as the resolution for a trap. Suggest removing the trap, and offer
  the comment only as a fallback.

This library is consumed by other Chaguar repos (committer, orderer), so a shared
function here has callers you cannot grep. A fix that guards one call site in this repo
leaves every downstream caller exposed.

### 2. Counterfactual deletion: does this line change anything?

For each added check, wrap, assertion, retry, field, parameter or config knob, ask:
*if we delete it, which test fails or which behavior changes?*

- Nothing changes. Then it is dead weight, and the finding is "drop it".
- Typical cases:
  - a wrap on an error path that never fires;
  - a nil check on a value every caller already guarantees;
  - a `select` whose every branch includes `default`;
  - an assertion that can't fail because the fixture guarantees it;
  - a config field or a function parameter that only ever carries one constant.
- Prove it: trace the reachable values, or delete the line in a scratch copy and run
  the tests. State which one you did.

### 3. Test validity: does the test fail without the fix?

For each new or changed regression test:

- **Run it on the base commit.** It must fail there. A regression test that passes on
  base is a Major finding, because it gives false confidence. Report the command you
  ran and its result.
- Check what the assertion measures:
  - **Production behavior.** Good.
  - **The test's own fixture**, e.g. it stores 5 and then asserts 5. That is a finding.
  - **A hand-built input standing in for a real one**, e.g. hand-assembled envelope or
    certificate bytes when `testcrypto` / `tlsgen` already build a real signed one.
    That is a finding.
- Prefer tests that go through the exported entry point a consumer would use. Flag
  tests that drive an internal helper with hand-built inputs when a test through the
  exported API already covers the same behavior.

### 4. Fake fidelity: does the fake behave like the real dependency?

Most fakes here are generated (counterfeiter under `mock/`, `mocks/`, `fakes/`; mockery
under `core/policy/mocks/`), so the generated code is not the risk — how a test
*programs* it is. A few are hand-written `mock.Mock` types (`msp/mocks/mocks.go`,
`core/aclmgmt/mocks/mocks.go`); for those the last bullet applies too. For each test that stubs a fake (`XReturns`, `XStub`, `On(...).Return`), open the
real implementation it stands in for and compare.

- The stub returns something the real implementation never returns for that input
  (a nil error where the real one always fails, a policy that accepts a signature the
  real evaluator rejects). That is a finding, even if the test passes. A fake that drifts
  from the real dependency makes the test check a system that does not exist.
- A real implementation is cheap to build from the repo's fixtures (`testcrypto`,
  `tlsgen`, a real `Bundle`). Ask whether the fake is needed at all.
- For a hand-written fake, list every piece of state it writes and find the code in the
  real implementation that writes the same state. Compare when and why it changes.

### 5. Removed and moved comments: did the reason survive?

List every comment the diff removes or moves. For each one:

- Did the *reason* it gave survive **next to the code it explains**? A reason that
  moved into a helper, a doc file, or a different branch no longer explains this code.
  Flag it, and suggest restoring the reason in place (shorter wording is fine).
  Shorter wording that now sits above a *different* check counts as lost. Check each
  surviving reason against the line it explains, not against the old text.
- Was it removed because the code it explained is gone? Then removing it is correct.
- In ported code, a removed Fabric comment is also a divergence from upstream; it needs
  the same justification as removed code.

Then read every **added or changed** comment against the code under it:

- Does it say what the code does, or the opposite for some inputs?
- Is it longer than the reason needs? The flow it narrates belongs in the test steps
  or the docs.
- Does it name the constraint that actually limits the code, or a nearby one?

### 6. Sibling consistency: does this concept mean the same thing everywhere?

When the PR changes how a shared concept is set or read, grep every other place that
sets or reads it. Shared concepts include a status code, a policy path, a config key, a
block metadata index, or a capability flag.

- One place now uses a different meaning than the rest. That is a finding. Offer the
  two consistent options: revert the exception, or apply the new meaning everywhere.

### 7. Reading the control flow: does it read the way it runs?

Flag constructs whose usual reading differs from what they do here:

- a `break` that only skips the rest of one iteration (it reads as "stop the loop");
- a loop that always runs once;
- a `select` that never blocks;
- a flag set and checked in one place only.

Suggest the construct a reader expects (`continue`, a `case`, a plain call). Check
that a test pins the behavior; if none does, suggest the assertion.

### 8. Duplication beyond Go

Apply the tests skill's duplication rule (the same 3+ lines in two or more places) to
everything in the diff, not only Go:

- CI workflow jobs that differ only in a matrix value;
- Makefile targets;
- `sampleconfig/` YAML and `testdata/` fixtures;
- test setup blocks.

Also check whether an existing structure (a CI matrix, a helper, a table) could
absorb the new copy instead.

## Reporting

- **Prove it, or ask it.** When a probe finds something you can't prove, post it as a
  question that names what you checked: "What input do these lines protect against?
  I found no caller that can reach them." Do not drop it. Hard Rule #2 forbids
  stating an unverified claim as fact; it does not forbid asking.
- **Severity:**
  - **Major:** a trap left in place (probe 1), or a regression test that passes on base
    (probe 3).
  - **Minor:** most other probe findings.
  - **Nit:** only when the fix is a deletion with no behavior change.
- **A drop reason needs the same evidence as a finding.** "A downstream repo might
  depend on it" is a hypothesis. Before dropping a finding for that reason, check the
  consumers (committer, orderer) or say you could not. If you can't confirm the reason,
  post the finding as a question instead.
- **Considered and dropped:** every probe hit you decide not to post goes into the
  review document's **Considered and Dropped** section, with the reason. The user
  reviews that list before posting and may promote items.
