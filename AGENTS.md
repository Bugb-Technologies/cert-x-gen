# Project agent memory

This file is the project's committed home for project-intrinsic agent knowledge: build, test, release, architecture, and sharp-edge notes that should travel with the code.

## CI gates that are easy to miss locally

- **`cargo fmt --all -- --check` is enforced.** Parts of the tree have historically been
  left unformatted, so a change can be format-clean in isolation and still fail. Run
  `cargo fmt --all` before pushing.
- **The suite runs on Windows.** Integration tests that exec a shell fixture fail there
  (`os error 3`), so gate any such test file with `#![cfg(unix)]` — see
  `tests/probe_contract.rs` and `tests/cli_baseline_pack.rs`.
- **Clippy has a non-zero baseline.** Compare the count against the merge-base rather than
  expecting zero: `cargo clippy --all-targets 2>&1 | grep -c '^warning: '`.

## Inline annotations this repo writes about itself

- Annotations here are **bare GuardLink verbs** (`@comment`, `@exposes`, …). Write new ones
  that way. The `@g.` prefix is the dialect of Giggs, a discontinued predecessor, and the
  estate was converted off it — the installed `guardlink` reads no `@g.` verb at all, so the
  whole corpus was invisible to it.
- **Two readers, and they do not read the same set.** `pentest/guardlink.py`'s `parse_inline`
  is cxg's own reader — thirteen verbs since 2026-09-09, when it was widened to the forms
  guardlink's Quick Syntax block TEACHES (a subset; `guardlink gal` is the grammar, and cxg
  does not read all of it — `@mitigates`' optional control clause and its `with` synonym are
  deliberately unread, GAP-44) — and it still ACCEPTS `@g.` on purpose, so the
  tolerance tests in `pentest/tests/test_inline_annotation_forms.py` keep their `@g.` fixtures
  and must not be "converted". `pentest/docs/ARCHITECTURE.md` ("Inline annotations") is the
  authority on what it accepts, including which verbs have a CONSUMER: `@confirmed`,
  `@feature` and `@owns` are recognised and deliberately consumed by nothing, and that is a
  stated contract, not an omission. The installed `guardlink` binary is the other reader;
  `guardlink gal` is its grammar.
- **Widen to what the installed guardlink ACCEPTS, never to what an instruction file teaches.**
  The two disagree: guardlink rejects `@exposes Dotted.Path (#id) to #threat` and bare
  `@source (#id)` as hard `validate` errors (SPEC 2.3 reserves the parenthesised id for
  definition verbs — board card GAP-36), so cxg must not read them either. Check a form by
  running `guardlink validate` over a fixture before building a reader for it.
- **A verb must OPEN a comment body, and one written inside a note's own description is not an
  annotation.** Prose explaining a verb, or recording a mitigation deliberately NOT written,
  must not be read as one — the real case is in guardlink's `tests/fixtures/expense-api`.
  **GAP-48 is CLOSED** (2026-09-12): a verb is read only where a comment body begins, matching
  the installed guardlink. `pentest/docs/ARCHITECTURE.md` § "A verb must OPEN the comment body"
  is the authority — the two places a body begins, the `.gal` half, and the measurement.
  A body opens ONLY at the start of a trimmed line: after an opener `//`, `#`, `/*` or `<!--`, or
  after the block-comment `*` body marker, plus a run of the marker's final character, whitespace,
  and then AT MOST THREE decoration characters drawn from `!<^|` — three, counted once, so `//!<^`
  reads and `//!<^|` is refused, matching the binary. There is no mid-line opener, no
  all-occurrences scan and no resume point — `_comment_body_starts` is one `startswith` returning
  at most one index, so a LINE yields at most one annotation. Narrowing to line-start DROPPED 223
  annotations over guardlink f3b36ce, siete 7df5848 and cert-x-gen 4b342e6, a cost PAID in a0bd9ba
  and not one a later round would pay, all 223 classified as string literals or generated markup
  rather than notes. Both walks decode with `utf-8-sig`, named rather than left to the machine's
  locale, so one repository cannot yield two annotation sets on two machines; `-sig` consumes a
  leading BOM as part of the decode, so a BOM'd first line reads and a BOM'd `@source` header still
  anchors its block. No per-line rule carries a BOM clause and none should be added. The openers
  include `<!--`, because
  guardlink reads an HTML-comment annotation in a `.html` file and narrowing PAST the binary is
  forbidden as firmly as widening past it — WITHIN THE DOMAIN THE TWO SHARE, which is the files
  cxg actually opens. Board card **GAP-57** — the six comment styles cxg does not honour, being
  `--`, `%`, `;`, `'` and `REM` from SPEC 2.9 plus `;;` as 2.9.1's repeat run of `;` — is a stated
  bound and NOT an instance of that domain qualifier: guardlink's `stripCommentPrefix` is not
  keyed on extension (only `commentStyleForExt` is, for continuation detection), so the binary
  strips them in every file it opens, measured at d52040b against 2.0.0 over those six and no
  others as 6 of 6 read INSIDE the walked extensions (`--`, `;`, `;;`, `'`, `REM` in `.py`, `%` in
  `.js`; cxg 0 for every one), the four non-quote styles among them being the 4 of 4 that carry
  the reason. Declining them is still right, and the figure is why: in those extensions only a
  string literal or a line of code can match one, so honouring them at line start adds 47 records
  across guardlink f3b36ce, siete 7df5848 and cert-x-gen 4b342e6, every one a line whose first
  character is a quote, while the four non-quote openers add 0 and lose 0 — and `'`, carried by
  the repeat rule to the docstring opener `'''`, would make cxg read a Python string literal as a
  comment.
  `pentest/docs/ARCHITECTURE.md` carries the measurement; extend `_TEXT_EXTS` and the opener set
  together or neither. **A third start, chaining a body wherever a description had CLOSED, was
  tried and REMOVED — do not rebuild it.** Any quoted word followed by a verb
  satisfied it, so `#`-prose-quote-verb read in cxg and as nothing in guardlink, and guardlink
  calls a chained comment a hard `Malformed` error: cxg may extend where the authority is SILENT
  and may not read what it REFUSES. Removing it DOES cost: the 22 siete notes recorded as its
  justification reproduce exactly on siete 7df5848, and guardlink reads ZERO from every one of
  them, so they were notes only cxg could see. **Chaining is gone in BOTH forms** — off a closed
  quote, and behind a second comment OPENER written later in the same comment, which the
  line-start rule removed with it. The bound the parser implements is ONE ANNOTATION PER LINE.
  **GAP-56 is CLOSED as obsolete**: the rule that created the trailing-comment asymmetry was
  removed, so a trailing comment and a whole-line comment now behave identically — that identity
  is why the card closed, not a residue of it. Do not re-file or re-investigate it.
  **GAP-52 stays OPEN and is its owner's to reframe.** Its mechanism — display markup where a real
  `#` or `//` sits immediately before a verb — no longer fires, because that marker is mid-line,
  and its residue measures ZERO on guardlink f3b36ce, siete 7df5848 and cert-x-gen 4b342e6. Zero
  there is a fact about that corpus at those commits, not a property of the code, so do not read
  it as the card being closed.
- **cxg reads annotations that enter no guardlink model by AT LEAST these routes, and the list is
  NOT claimed to be exhaustive:** GAP-69 (`@shield` regions), GAP-72 (the double-star body run),
  GAP-73 (the unterminated HTML comment), GAP-74 (the `@comment` pragma tail), GAP-75 (the
  terminator whose opener sits inside the description), and the tail admissions on GAP-65 (any
  at-token after a complete annotation, and a second closed description). The rule that cxg may
  extend where the authority is SILENT and may not read what it REFUSES is the standard this
  estate holds itself to, NOT a description of where it already stands, and the test is whether
  the annotation ENTERS GUARDLINK'S MODEL rather than whether guardlink complains — silence does
  not license reading, or cxg could read arbitrary text on the same argument.
  `pentest/docs/ARCHITECTURE.md` is the authority for every route.
- **DO NOT PUBLISH A COUNT OF THEM.** Three rounds shipped three totals and each was falsified by
  the next reading, including the round whose job was fixing the total: a count is a completeness
  claim about a set nobody has enumerated, so the step to remove is writing one, not getting one
  right. And the routes the totals omitted were the WORSE half — GAP-69 is a deliberate recorded
  exclusion and GAP-72, GAP-73, GAP-74 and GAP-75 are mere SILENCE, while every tail admission is
  a HARD REFUSAL: measured at 83ad8a6 against guardlink 2.0.0, the binary reports 1 error and 0
  model records for each of `// @audit #api -- "y" @later`, `// @audit #api -- "a" -- "b"`,
  `// @flows #api -> #db via redis -- "d" # noqa` and
  `# @comment -- "closed note" @audit #real-api -- "second"`, and cxg read one live annotation
  from every one. The `@flows` one is no longer read (see the `@flows` entry below); the other
  three still are.
- **`@shield` regions — board card GAP-69.** cxg honours no `@shield:begin`/`@shield:end` region,
  so it reads annotations the installed guardlink DELIBERATELY EXCLUDES from its model —
  **36** across guardlink f3b36ce, siete 7df5848 and cert-x-gen 4b342e6, all in guardlink's own
  repository (`src/agents/prompts.ts` 30, `templates.ts` 4, `migrate-mode.test.ts` 2). That counts
  annotations inside a MATCHED begin/end pair. A figure of 37 stood here and is withdrawn: it
  came from treating an UNCLOSED `@shield:begin` as running to end of file, and the only such
  begin in the tree is one NAMED inside a template string in `src/cli/index.ts` — the
  string-literal reading class this branch exists to remove. guardlink opens no region there
  either, reporting `shields 0` on a fixture carrying that line, so cxg reading below it is
  correct rather than a suppression miss. Suppression was ruled out for this branch rather than
  overlooked: region state carried across lines is new machinery with its own failure modes (an
  unclosed begin, nested pairs, a region opened in one comment and closed in another), where every
  other change here REMOVED an admission. The instruction files already tell authors not to
  annotate inside `@shield`, so the construct is known and only the implementation is absent.
- **The DOUBLE-STAR body run — board card GAP-72.** `_body_start_after` consumes a run of the
  marker's final character for every non-HTML marker, so a line whose trimmed start is `**` opens
  a comment body in cxg while the binary reads nothing from it. Measured exhaustively rather than
  sampled, and RE-DERIVED 2026-09-13 on this branch head against guardlink 2.0.0 after the
  decoration boundary was scoped back to the join — the figure is what that run reports, not what
  an earlier commit claimed: over all 4,680 line-start prefixes of length 1-4 drawn from
  `/ # * ! < ^ | space`, one file per prefix carrying `@audit #api -- "d"` and the verdict read
  from guardlink's own model, the two diverge on 46, every one cxg 1 / guardlink 0, and every one
  begins — after any leading spaces — with a DOUBLED `*`. Zero in the other direction, which is the
  half a narrowing breaks first and the half the figure exists to defend. Identical over `.js` and
  `.py`, since both readers key on the marker rather than the extension. It is carried as a BOUND
  rather than fixed here because narrowing it means
  special-casing the double star out of general marker-run handling — new discrimination rather
  than an admission removed, which is the opposite of every other change on this branch. Guarding
  the run with `marker != _BLOCK_BODY_MARKER` takes that differential to zero and costs 0
  annotations on the three corpora, so the count is not what decided it; the shape of the fix is.
- **The UNTERMINATED HTML comment — board card GAP-73.** `<!--` opens a body here and the binary
  also requires the comment to CLOSE: `<!-- @audit #api -- "d" -->` in a `.html` file reads 1 on
  both, and the same line without `-->` reads 1 here and 0 there, with `validate` clean. The
  missing terminator is the discriminator, not HTML comments and not the mid-line case, which both
  readers already refuse. The `<!--` opener stays; it and the tail terminator are two rules that
  name the same characters.
- **The `@comment` PRAGMA TAIL — board card GAP-74.** `// @comment -- "x" # noqa` in a `.js` reads
  here and is silence there (0 errors, 1 "looks like prose" warning, file unannotated), admitted by
  `_PRAGMA_TAIL_ALTERNATIVE` for `_PRAGMA_TOLERANT_VERBS` = `{comment}` alone. **Distinct from
  GAP-65**, which is the `\s+@\w` at-token rule reaching every bounded verb — proven orthogonal by
  disabling each alternative in turn, and the at-token shape is a hard `Malformed` error in
  guardlink where the pragma one is silent. Cite GAP-74 for one and GAP-65 for the other; do not
  merge them. Keeping the admission is deliberate (a lint pragma must not cost an author their
  intent note) and deliberate is not the same as modelled, which is why it is counted.
- **The decoration boundary belongs to the JOIN, not to the body start, and merging them is a
  measured regression.** `_decorations_after` says WHICH characters decorate a marker and how many;
  `_marker_tail_decorations` adds the join's rule that the run counts only where whitespace or end
  of text follows it, because there a decoration against TEXT may be the author's own character.
  At a body start there is no description to protect and consuming the run is how the verb is
  found, so the same rule there loses whole annotations: with the boundary shared, `//!@audit`,
  `///<@audit`, `//!<@audit`, `/**<@audit`, `/*!@audit`, `#<@audit`, `##<@audit` and a block-comment
  ` *<@audit` body line each read 1 on guardlink 2.0.0 and 0 here. A RULE IS SCOPED TO THE QUESTION
  IT ANSWERED; sharing an implementation is not evidence of sharing a rule.
  `_FLUSH_BODY_STARTS` in `pentest/tests/test_inline_annotation_forms.py` pins those spellings on
  BOTH sides — our parser and the installed binary — and is what goes red if the two merge again.
- **Closing GAP-48 did NOT close GAP-32, though the card predicted it would.** A verb on a
  CONTINUATION line does open that line's comment body, so the rule admits it and must; the
  continuation line remains an open bound. What GAP-48 did close, besides prose generally, is
  the opener whose join FAILS — that verb sits mid-line and is now refused. The join stopping at
  a continuation line is still not the fix: `parse_inline` reaches that line again on its own
  turn and emits. Do not attempt the closure without re-reading the measurement in
  `pentest/docs/ARCHITECTURE.md` — the obvious one loses 191 descriptions in siete and overturns
  a standing PR-74 decision. Prose in this estate has ONE rule now, because this parser reads its
  own source: do not BEGIN a comment line with a verb followed by its arguments. The second rule
  is retired — a marker written mid-line immediately before a verb you are only NAMING reads
  nothing, since that marker opens no body. Spelling the verb apart from its arguments
  (`` `@flows` `` then `` `#p -> #q` ``) is still the safest habit.
- **guardlink's grammar is a TABLE in its source, and that is the authority to derive from.**
  `guardlink gal` teaches by example and enumerates no character class; the grammar itself is
  the `PATTERNS` table in `src/parser/parse-line.ts`, built from ~10 named constants
  (`TAG_SEGMENT`, `ASSET_REF`, `ID_DEF`, …), with `comment-strip.ts` defining what is stripped
  before matching. Find the checkout with `readlink -f $(which guardlink)` — the installed
  binary is a symlink into it — then VERIFY before trusting it: `dist/parser/parse-line.js`
  must carry the same constants as `src`, since only `dist` is what runs. One derivation from
  that table explained every dimension six rounds of hand-trimming had missed one at a time.
  Do not hand-write a grammar, and do not derive one axis while holding another constant.
- **Every `PATTERNS` entry is anchored `^…$` (28 of 28, checked over `dist`), so cxg carries an
  END BOUND** (`_tail_rule` in `pentest/guardlink.py`): an annotation must consume the
  rest of its line, bar a comment terminator WHOSE OPENER IS ON THAT LINE (guardlink strips one
  only through anchored patterns that require it, so a free-floating terminator reads forms the
  binary calls Malformed; `-}` and `*)` are dropped outright, since no extension cxg walks uses
  `{-` or `(*`), a further at-token, or an unclosed description —
  plus, for `@comment` ALONE, a separated trailing code comment. That one-verb limit is the
  binary's: with ` # noqa` appended, `@comment` is the only verb it leaves SILENT and the other
  twelve are hard `Malformed` errors, so extending there is allowed and extending elsewhere is
  reading a form guardlink refuses. Keep it — a lint pragma must not cost an author their
  intent note.
- **`@flows` conforms to its definition in both directions, and has no exemption or tolerance.**
  `_RE_FLOWS` is spelled from guardlink's `flows` PATTERNS row and anchored to the end of the
  comment body, because the `via` mechanism runs to the end of the body; chains are one record
  per hop; a via-less flow is read and marked `not_chainable`; a route mechanism keeps method and
  whole path (`flow_route`); malformed `@flows` lines are reported, never dropped.
  `pentest/docs/ARCHITECTURE.md` § "`@flows` reads to its definition" is the authority. Its
  tests run guardlink's own conformance corpus, VENDORED under
  `pentest/tests/fixtures/guardlink-conformance/` with the guardlink commit it came from — refresh
  it from a released guardlink, never from `main`.
- **The bound is only ever as right as the clause in front of it.** Every tail it refuses is a
  clause cxg declined to read, so a clause NARROWER than the shared grammar turns valid work
  into a silent zero. That is not hypothetical: landing the bound over a `#`-only threat
  reference and a hard-coded `cwe:`-then-`owasp:` tail cost 72 shapes guardlink models. Before
  adding or tightening a clause, measure the OTHER direction.
- **The cross-product is re-runnable; use it rather than reasoning about either parser.**
  `test_no_form_the_installed_guardlink_refuses_is_read_as_a_declaration` and
  `…_accepts_is_refused_outside_a_stated_bound` put 9,152 cells of {endpoint form} ×
  {trailing character} × {verb × operand position} × {threat/control operand} × {ext-ref tail}
  to the installed binary and fail on drift, skipping where guardlink is absent. Any change to a
  verb pattern should be measured through it. Check a candidate rule in BOTH directions: reading
  more than guardlink and refusing what it accepts are the same defect, and the second is the one
  derivations keep committing. **A cross-product does not eliminate the blind spot; it relocates
  it to the choice of which dimensions to cross** — so read what the grid does NOT cross, written
  beside its tables, before trusting a claim it supports. The severity bracket and `@boundary`'s
  separator are two dimensions it still holds constant, and each carries a known surviving
  superset there (`_SEV`, `_RE_BOUNDARY`).
  `pentest/docs/ARCHITECTURE.md` § "The END BOUND" carries the derivation and the numbers.
- **ANY CORPUS FIGURE THAT SHIPS MUST NAME THE CORPUS COMMIT.** A count measured against an
  unnamed or stale checkout is not a measurement, it is an anecdote with a number on it. A round
  here nearly shipped "66 annotations lost in siete" measured on a checkout twelve days stale,
  whose `origin/main` predated the PR that converted the estate off the `@g.` prefix — the real
  figure at siete `main` 733c0fb is 97, and every `@g.`-prefixed example cited alongside it no
  longer exists. Name the corpus commit, the cxg base and head, and the guardlink version, or do
  not ship the number.
- **A verb written inside a note's own description is not an annotation.** Prose explaining a
  verb, or recording a mitigation deliberately NOT written, must not be read as one — the real
  case is in guardlink's `tests/fixtures/expense-api`. This is one defect in three places
  (continuation line, opening line, and a note that opens and closes on one line); the LAST TWO are
  closed outright, and any new verb widens the surface of all three. The opening line is closed by
  the OPENING RULE and not by the narrowing inside `parse_inline`'s join branch: a verb quoted in an
  unterminated note sits mid-line, so it opens no body whether or not the join succeeded — measured
  on this head, an unterminated note naming a `@validates`, a `@handles` or a `@boundary` emits
  nothing. **The CONTINUATION line is the OPEN BOUND — board card GAP-32.** The join stopping at a
  continuation line is not the fix: `parse_inline` reaches that line again on its own turn and
  emits. Do not attempt the closure
  without re-reading the measurement in `pentest/docs/ARCHITECTURE.md` — the obvious one loses
  191 descriptions in siete and overturns a standing PR-74 decision. The END BOUND NARROWED
  both without closing either: a continuation line whose quoted verb leaves a TAIL no longer
  emits, one that ends the line still does. Until they are closed, prose
  in this estate must spell a verb apart from its arguments (`` `@flows` `` then
  `` `#p -> #q` ``), because this parser reads its own source — and BACKTICKING the verb is what
  actually protects it, the pattern then needing whitespace where the backtick sits.
  **THE WALK AND THE JOIN NOW DISAGREE ABOUT WHAT AN ANNOTATION IS**, and that is the headline,
  not any one note it loses. `_annotations_on_line` requires the END BOUND; the join's
  nested-annotation stop is still the raw `_VERB_RULES` patterns with no tail check. The two were
  IDENTICAL before the bound landed, and `_VERB_RULES` exists precisely so the walk, the join and
  the opener cannot diverge — so a line the walk refuses to read can still kill a wrapped note.
  Head is not worse than base (base fabricated an `@audit` and lost the note; head is merely
  silent), so nothing regresses against `origin/main`, but a different symptom will surface next
  time. Filed on GAP-32 and declined for this branch: the remedy reaches into its parked
  measurement. GAP-32 used to be described as one way a broader root cause fired — cxg reading a
  verb ANYWHERE in a comment. That root cause is **GAP-48, and it is closed**, as the entry above
  states; the anchor it called for is `_comment_body_starts`, and the `.gal` trap it warned of was
  solved rather than hit, the sidecar walk passing its own body start
  (`test_a_gal_body_opens_at_the_line_and_still_refuses_prose` pins it). Cite GAP-32 for the
  continuation line and do not describe the general case as open.
- **`@source` and `@sink` are still in the Giggs form, deliberately.** guardlink has no
  `@sink` verb, and its `@source` is an unrelated `file:line` anchor directive — a bare
  `@source (#id) -- "…"` is a hard `guardlink validate` error, not a working annotation. Both
  need re-expressing in guardlink's grammar, not de-prefixing.
- **guardlink does not join a wrapped description; `parse_inline` does.** A note whose
  description runs onto a second comment line is reported by `guardlink validate` as "looks
  like prose" and is not in its model. That is a guardlink bound, not a defect in the note.
- **Escape a quote inside a note as `\"`.** An unescaped one truncates a single-line
  description at that point, and on a wrapped note's continuation line it loses the whole
  annotation silently — no error, the note simply stops being read.
- Any change there must be measured through the real `parse_inline` over a fixture, never by
  asserting on a regex's source; `pentest/tests/test_inline_annotation_forms.py` is the pattern,
  including the tests that pin what must NOT match.
- **A fix round may not weaken a test to make its own change pass.** If an existing test
  fails, either the change is wrong or the test was wrong, and which one it is must be argued
  explicitly — never settled by editing the test and moving on. A test relabelled "tolerated"
  by the round that broke it is a regression with paperwork. This happened here: a round
  moved a verb off position 0 in a fixture so its new stop stopped firing, and shipped green
  while silently losing a whole wrapped note.
- **A test's meaning depends on the code around it.** A later change that adds an early exit
  can silently empty a test that used to matter, and nothing goes red to say so. The only
  defence is to ask whether the guard would still FAIL if the thing it guards were removed;
  if deleting the guarded code leaves the test green, the test is not guarding it. This is a
  different species from a weakened fixture — nobody edited the test. The nested-annotation
  stop added an early exit that a 4,000-opener performance fixture hit before the continuation
  cap was ever approached, so it stopped testing its subject and stayed green.
- **A correction is itself a generator of false claims.** The sentence written to fix a false
  sentence is written at the moment the author feels most certain they finally understand the
  thing, which is exactly when they stop checking. It happened here: the edit that removed
  "neither closable from cxg" from bound 3 introduced "filed rather than built here" in the same
  paragraph, and no card had been filed. Prefer DELETING a false sentence to REPLACING it. When a
  replacement is necessary, make it a statement verifiable at the instant of writing — never one
  whose truth depends on a future act by anyone, including the author. **Verifiable-when-written
  is enough for a statement about this repository's own code and not for one about state another
  party owns**: "no board card names it" was true when written and went false when someone filed
  one (GAP-61), because it asserted the ABSENCE of an external record anybody could create. Cite
  what exists rather than asserting what does not.
- **An asymmetry justifies COMPLETING something, not BUILDING something.** "The same note
  reads on one line and vanishes when wrapped" is evidence of an oversight only where closing
  it adds no new discrimination — the `/**` opener was an incomplete marker set and was
  completed. Where closing it needs new logic, especially logic that weakens an existing
  safety check, the asymmetry is evidence of a BOUND: document it and file it, do not remove
  it. The trailing-comment opener is that case (GAP-34); `pentest/guardlink.py`'s
  `_line_comment_marker` carries the reasoning.

## CI: what is required, and what is deliberately merge-only

- **The required checks live in a repository RULESET, not in `ci.yml`.** Read them with
  `gh api repos/Bugb-Technologies/cert-x-gen/rulesets` and then the individual ruleset id;
  `main-integrity` requires exactly `Check`, `Format`, `Clippy`, `Test (ubuntu-latest)` and
  `Test (macos-latest)`. `Build`, `Pentest (Python)` and `Test (windows-latest)` are NOT
  required. A matrix job's check name is `<name> (<matrix values, in order>)` — confirmed
  against real check runs, so `Build` reports as
  `Build (ubuntu-latest, x86_64-unknown-linux-gnu, cxg)`.
- **`Test (macos-latest)` is a standalone job whose NAME is load-bearing.** It is merge-only
  (`if: github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/tags/')`) and is a job
  of its own rather than a matrix leg so the skip is visible. Renaming it, or folding it back
  into the `test` matrix under an expression, leaves that required context with nothing to
  report and DEADLOCKS every pull request. `build` carries the same condition and is safe to
  rename, because it is not required.
- **A skipped job satisfies a required check.** GitHub reports a conditionally-skipped job as
  successful to the ruleset, so a green pull request does NOT mean macOS tests ran. That is an
  accepted trade, not a bug; the honest fix is dropping `Test (macos-latest)` from the ruleset,
  which is a repo-admin change to state this repository's files do not hold — read the ruleset
  rather than assuming either way.
- **`ci.yml`'s `build` job ships nothing.** It `upload-artifact`s a run artifact as a
  cross-platform compile smoke test. Release binaries come from `release.yml` on a `v*` tag,
  which `ci.yml` cannot affect.
- **`concurrency` groups on the PR number, falling through to `github.run_id` on a push**, so
  pushes to a pull request supersede each other and merges to main never cancel one another.
  Do not simplify the group to `github.ref`: that makes consecutive merges cancel each other.

## Cutting a release

- **The version lives in `Cargo.toml` alone.** Every user-visible version string derives from
  `env!("CARGO_PKG_VERSION")` (`src/banner.rs`, `src/lib.rs`, `src/main.rs`, `src/config.rs`'s
  default `user_agent`, `src/output.rs`, `src/sandbox/import_export.rs`). Bump it, then
  `cargo update -p cert-x-gen --offline` to carry it into `Cargo.lock`. `install.sh` resolves the
  latest release dynamically and needs no edit.
- **Three hand-maintained copies do NOT derive and go stale silently**: the `--tag vX.Y.Z` example
  under README's "From Git", `user_agent:` in `cert-x-gen.example.yaml`, and the `@comment`
  release line above `version =` in `Cargo.toml`. They are illustrative, so nothing fails when
  they disagree with the crate — which is exactly why they were two releases stale.
- **`CHANGELOG.md` is the only hand-written release note.** `.github/workflows/release.yml` sets
  `generate_release_notes: true`, so GitHub builds the release page from PR titles and the
  changelog does not reach it unless someone pastes it there.
- The release workflow triggers on `push: tags: ['v*']` and publishes everything with no human
  gate after the tag — binaries, `SHA256SUMS`, a ghcr image, the Homebrew tap and `cargo publish`.
  crates.io is irreversible: a consumed version number can be yanked but never reused.
- **The Homebrew tap moves only if `TAP_GITHUB_TOKEN` works, and it is the LAST thing to run.**
  An expired token left the tap on 1.7.0 through 1.9.2 while everything else shipped.
  `tap-token-check.yml` checks it weekly (fails under 21 days left) and on demand; after
  replacing the secret, re-run the failed `Update Homebrew Tap` job, not the release.
  `.github/scripts/check-tap-token.sh` states the permissions the token needs.

## Releasing bravos-cxg (the bravos-scan branch)

- **bravos-cxg is released only from bravos-scan, by `bravos-cxg-release.yml`, on a
  `bravos-cxg-v<version>` tag.** The tag must equal `Cargo.toml`'s version and its commit
  must be on bravos-scan, or the `Check tag` job refuses. It publishes the five
  `bravos-cxg-<os>-<arch>` binaries, `SHA256SUMS` and keyless Sigstore build provenance, and
  never marks the release latest, so the public cxg's `install.sh` keeps finding the public
  cxg. No crates.io, Homebrew or image. A pull request that edits the workflow builds every
  leg and publishes nothing.
- **On bravos-scan `release.yml` cannot run** (manual trigger only, and its build job is
  `if: false`): a tag runs the workflow file at its own commit, so a `v*` tag on a
  bravos-scan commit would otherwise publish the public cxg from Bravos-only code. Main's
  copy is unchanged.
- The Bravos CLI (joseph) reads these releases through its `pin-bump` and installs them by
  the SHA-256 it pins; the asset names are a contract with `ASSETS` in joseph's
  `scripts/pin-bump.mjs`.

## Templates

- Detection templates live in a separate repository; `templates/` holds only the
  per-language skeletons embedded into the binary at compile time. See `templates/README.md`.
- A test that needs a real detection pack vendors its own copy under `tests/fixtures/`
  (see `tests/fixtures/cli-baseline/pack/`) rather than reaching for one in another
  repository, so this repository's suite is green on its own contents.
- A file's **extension and identity metadata** decide whether cxg discovers it as a template, and there are two
  independent allow-lists that must agree: the scan loader (`src/template/engine.rs`) and
  the `template validate` walk (`src/main.rs`). Helpers without `@id:` or `@name:` headers
  (top-level `id` or `name` for YAML) are reported as skipped-non-template. Explicit
  `--templates <file>` selection still loads the named file directly.
- `bravos-cxg template validate` gates `bravos-cxg template add`, but
  **not** `bravos-cxg scan` — a template can run fine and still fail validation.

## Measuring the probe engine end to end

- **bravos-cxg writes no probe.** `pentest run`, AI generation, deterministic templates,
  mutation retries, `--goal`, `--threat-id`, the route allowlist, Tauri and the legacy py path
  were removed (2026-12). Probes run only through `bravos-cxg scan --templates DIR`; do not
  reintroduce a generation path. `pentest` keeps auth, scope-init and install.
- `bravos-cxg scan` shells out to `~/.cert-x-gen/pentest/cxg_pentest.py`, which is a COPY
  installed by `bravos-cxg pentest install` — it can be older than the checkout. To measure your
  own changes, run the checkout's script directly; the Rust side only forwards argv.
- The Python entry point is `python3 pentest/cxg_pentest.py pentest --scan-dispatch --target …
  --codebase … --template-dir …`. Without `--scan-dispatch` it refuses (exit 4), because
  only scan may dispatch it.
- `main()` runs a profile-kind pre-flight that exits 4 before `run_pentest` is ever called,
  so a measurement needs a real profile in `~/.cert-x-gen/auth/<name>.json` or it will exit
  on that instead of on the thing being measured.
- **PyYAML is needed for `--scope-file` and is only CHECKED, never installed.**
  `bravos-cxg pentest install` verifies it alongside playwright and prints a pip
  line; it is pinned in `pentest/requirements.txt`. Without it every `--scope-file` is
  refused — see `pentest/README.md` § `bravos-cxg pentest scope-init`.
- `--scope-file` fails CLOSED: an unreadable file refuses the run with exit 4 and never
  degrades to defaults, while omitting the flag is a normal run on defaults. Absent is not
  unreadable, and the two must not be conflated. The load runs twice on purpose — once in `main()`'s
  pre-flight, so the refusal beats `--interactive-auth` and `--creds-file`, and once in
  `run_pentest`, which is the config the scan enforces and keeps direct invocation correct.
  `pentest/docs/ARCHITECTURE.md` § `scope.py` is the authority;
  `pentest/tests/test_scope_file_refusal.py` pins every half.
- **The browser is host-contained by a PROXY, not by `check_url` and not by `route()`.**
  `check_url` sees only the URL a template names. Playwright's `route()` handler sees only
  the first URL of a redirect chain, so a "simpler" route-based containment lets every
  redirect hop through. `WebSubstrate.open` points each context at
  `browser_containment.ContainmentProxy`; any new browser context, or any Python client
  that dials a host itself (as `cxg.race` does), needs the same containment or a
  `check_url`. WebRTC UDP is closed by a launch switch, not the proxy. ARCHITECTURE.md
  § "Browser containment" carries the bounds (Electron, DNS rebinding); `pentest/tests/test_browser_containment.py` goes red if it is removed.

## The finding -> exposure join (`guardlink hypothesis confirm --from-scan`)

- `pentest/docs/ARCHITECTURE.md` § "The exposure identity a finding carries" is the authority for
  the whole design, and this section adds only what that section does not own. It states what
  report.json puts on the wire, why the key is `{file, line}` and not `(asset, threat, file)`, the
  positive `from_sarif` gate on stamping, the drift withdrawal and the defensive re-stamp beside
  it, the ambiguous-collapse rule and its `withheld_keys` granularity, the two `identity_withdrawn`
  writers and the three `kind`s of `not_selected_threats`, and the three measured bounds. Its
  § "Every site that attaches an exposure identity, and its proof" is the table a new site belongs
  in or it does not belong in the code. `pentest/tests/fixtures/shared-threat-name/README.md`
  carries the collision the key exists for.
- **Re-measuring the join needs a COPY of the target repository.** `importScan` writes
  `.guardlink/hypotheses.json` into the root it is pointed at, and `--from-scan` refuses a report
  outside that root, so a measurement against a real corpus copies the repo (`git archive HEAD |
  tar -x`) and puts the report inside the copy. Delete the ledger between shapes or the second
  measurement starts from the first one's outcome.
- `parse_sarif` also reads guardlink's `confirmed-exploitable` results as hypotheses. Their
  location is the `@confirmed` line, which is not an `@exposes` line, so findings derived from
  them cannot join by location and fall to the `(asset, threat)` tier. Measured on temporal: 7 of
  148 results, of which 4 joined on the fallback and 3 were refused as ambiguous.
- **`.gitignore` ignores `*.json` tree-wide.** A fixture that needs a JSON file needs `git add -f`
  or an allow-list line; `.sarif` is not affected.

## guardlink's declared context and boundaries

- **A SARIF run with `properties.sarif_profile_version` ≥ 1 is read from its own members**
  (`codeFlows`, `relatedLocations`, `logicalLocations`, `run.graphs`); the source-comment scan is
  the fallback for older SARIF only. A result in such a run with no `codeFlows` is guardlink
  saying no chain ties to the claim — do not top it up from the scan. `pentest/docs/ARCHITECTURE.md`
  § "Declared context" is the authority; `pentest/tests/test_sarif_declared_context.py` runs both
  shapes over one vendored codebase (`tests/fixtures/guardlink-declared-context/`).
- **A boundary hypothesis must never demote a declared threat**: tier 1 in `_guess_tier`, never
  collapsed in `_dedupe_by_probe_shape`, no exposure identity, its claim key in its own
  `@boundary_claim_key` header. A side is DECLARED (`@boundary from <outer> to <inner>`,
  `basis: "declared"`, wins over inference) or INFERRED for an undirected boundary; cxg infers
  none itself, so an undirected one between two declared assets yields no hypotheses. A declared
  outer ASSET is not a principal: its stand-in routes are those reaching it
  (`pentest/boundary_hypotheses.py`). Its corpus is vendored beside `flows.json`, and only the
  `sides` half runs: the inline reader follows the INSTALLED guardlink, which predates the form.

## The code graph (`pentest/code_graph.py`)

- **Optional, detected, never required.** The probe engine reads routes and the reachable-sink
  answers from `codegraph-mcp` / `bravos graph` when a graph exists for the codebase; every
  failure is a `GraphView.status`, never an exception. `pentest/docs/ARCHITECTURE.md`
  § `code_graph.py` is the authority. The released bravos wheel may bundle a `codegraph-mcp` too
  old to publish `codegraph_routes`/`codegraph_attack_surface` (status `unsupported`); point
  `$CXG_CODEGRAPH_MCP` at a newer build to measure.
- **The optional inputs (route access, untested reach, entry reach, dependency advisories)
  degrade one call at a time**: transports answer per call (`query_each`), so an older build or
  a refused symbol costs only that answer, recorded under `code_graph.inputs` in report.json.
  Route access reaches triage only through the `// @route_access` template header, and
  `unknown` is never read as public — not in the prompt, the header or `mutator.classify`. A
  fake transport must answer by tool name; `tests/test_graph_inputs.py`'s `_Graph` is the pattern.
- **The pentest suite runs as if no graph tooling were installed**: `tests/conftest.py` stubs
  `code_graph._transport` for every test, so a developer's indexed graphs cannot change ranking
  results. A test that needs the graph installs its own transport. The one live test uses
  `$CXG_CODEGRAPH_MCP` + `$CXG_CODEGRAPH_BUILD` and writes its graph under `tmp_path` via
  `BRAVOS_CODEGRAPH_DIR`.

## Instrumentation preflight

- `detect_instrumentation` (`src/engine/common.rs`) reads the **symbol table**, never the
  file's bytes. A binary that merely *names* a sanitizer is not an instrumented build --
  cxg's own binary carries `INSTRUMENTATION_MARKERS` as string literals, and the byte scan
  this replaced reported an ordinary `cargo build` of cxg as carrying all seven sanitizers,
  which made `--require-instrumentation` pass on a build that could show nothing.
- A fixture for anything in that path must therefore be a **real compiled object**, not a
  magic number followed by a marker string. `engine::common::object_fixtures` builds them
  with `cc`; every test that uses one is `#[cfg(unix)]`, because the suite runs on Windows
  and there is no `cc` there.

## The instrumented build assist (`bravos-cxg build --instrument`)

- **Nightly Rust is a real dependency** (`-Zsanitizer` is unstable, no stable equivalent).
  `tests/build_instrument.rs` explains itself and passes when nightly is missing rather than
  failing the build; do not turn that into a hard failure. `src/build/cargo.rs`'s module doc
  is the authority on the four load-bearing build flags.
- The proof toy's manifest is checked in as
  `tests/fixtures/build-instrument/cargo-manifest.toml`, **not** `Cargo.toml`, and the test
  materialises it into a temp directory. Renaming it to `Cargo.toml` nests a package inside
  the package under test and breaks `cargo build` and `cargo fmt --all`.

## Maintaining this file

Keep this file for knowledge useful to almost every future agent session in this project.
Do not repeat what the codebase already shows; point to the authoritative file or command instead.
Prefer rewriting or pruning existing entries over appending new ones.
When updating this file, preserve this bar for all agents and keep entries concise.
