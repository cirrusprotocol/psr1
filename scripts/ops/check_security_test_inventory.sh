#!/usr/bin/env bash
# Deterministic two-way security-test inventory gate.
#
# Authority: CIRRUS_A1_A2_A6_SECURITY_REMEDIATION_IMPLEMENTATION_CONTRACT.md
#            (revision 3) §4.2, §4.2.1, §4.2.2, §4.2.3 — implementation unit S3.
#
# Usage:
#   bash scripts/ops/check_security_test_inventory.sh rust
#   bash scripts/ops/check_security_test_inventory.sh typescript
#
# The mode argument is MANDATORY. There is no default mode: a missing or
# unrecognised mode exits non-zero.  Both modes are two-way:
#
#   REGISTERED -> EXECUTED   every registered target/suite must exist on disk
#                            and must actually be executed by the gate.
#   REQUIRED   -> REGISTERED every target/suite discovered inside the bounded
#                            authorised naming family must be registered here.
#
# MODE rust        Runs in the `solana-integration` job.  Discovers the LiteSVM
#                  security binaries, validates them against the literal
#                  inventory in both directions, builds the cargo selector from
#                  the discovered set, executes the ignored tests against the
#                  same-job SBF artifact, and asserts each binary's passed count.
#                  This mode MUST NOT invoke node, npx or npm — the Solana-target
#                  job deliberately provisions no Node (contract F-06 closure
#                  NODE_REQUIRED_IN_S3_JOB: NO).
#
# MODE typescript  Runs in the existing Node-capable host `ci` job, immediately
#                  before `npm run test:zk-indexer`.  Inventory only: it executes
#                  no test.  It proves that every mandatory TypeScript security
#                  suite is registered here AND enumerated exactly once in the
#                  package.json `test:zk-indexer` execution surface, and that no
#                  suite in the bounded discovery family escaped registration.

set -euo pipefail

# ── Output helpers ────────────────────────────────────────────────────────────
red()    { printf "\033[1;31m%s\033[0m\n" "$*"; }
yellow() { printf "\033[1;33m%s\033[0m\n" "$*"; }
green()  { printf "\033[1;32m%s\033[0m\n" "$*"; }
dim()    { printf "\033[2m%s\033[0m\n" "$*"; }

FAILURES=0

# fail <CODE> <detail...> — record one deterministic, named failure.
fail() {
  local code="$1"; shift
  red "  FAIL  ${code}"
  local line
  for line in "$@"; do
    red "        ${line}"
  done
  FAILURES=$((FAILURES + 1))
}

# ── Repository root ───────────────────────────────────────────────────────────
if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  red "Not inside a git repository. Run from the repo root."
  exit 1
fi
cd "$(git rev-parse --show-toplevel)"

# ══════════════════════════════════════════════════════════════════════════════
# RUST / LiteSVM INVENTORY  (contract §4.2.1)
# ══════════════════════════════════════════════════════════════════════════════

# Authoritative required inventory: "<binary name>:<expected #[ignore]d test count>".
# Counts are source-backed. The three pre-existing binaries carry the 23 tests
# the contract pins (litesvm_real_proof 2, litesvm_private_claim_real_proof 8,
# litesvm_private_claim_scaffold 13). S12 appends its three new binaries:
#
#   litesvm_note_tree_canonical  7   G3-G6   canonical tree, root ring, A1 regression
#   litesvm_deposit_note_bind   15   G14-G24 mandatory deposit binding + OIM-1
#   litesvm_custody_floor       13   G9-G12, G25  backing floor + migration guards
#
# Total after S12: 58 ignored tests across six binaries.
#
# .github/workflows/ci.yml is NOT touched by S12, because this script owns
# discovery, the inventory, the selector and the counts.
REQUIRED_LITESVM_BINARIES=(
  "litesvm_real_proof:2"
  "litesvm_private_claim_real_proof:8"
  "litesvm_private_claim_scaffold:13"
  "litesvm_note_tree_canonical:7"
  "litesvm_deposit_note_bind:15"
  "litesvm_custody_floor:13"
  # B12: litesvm_psr1_transition 40 — PSR writer, packet gate, B01-R (total 98 across seven).
  "litesvm_psr1_transition:40"
  # B13: litesvm_psr1_client_flow 2 — TS-signed transcript carrier + self-check (total 100 across eight).
  "litesvm_psr1_client_flow:2"
)

LITESVM_TEST_DIR="programs/shielded_pool_anchor/tests"
CARGO_PACKAGE="shielded_pool_anchor"
SBF_ARTIFACT="target/deploy/shielded_pool_anchor.so"

mode_rust() {
  yellow "▸ Rust / LiteSVM security-test inventory"
  echo ""

  # ── 1. Inventory self-consistency: no duplicate registration ────────────────
  local names=() entry name count
  for entry in "${REQUIRED_LITESVM_BINARIES[@]}"; do
    names+=("${entry%%:*}")
  done
  local dupes
  dupes="$(printf '%s\n' "${names[@]}" | sort | uniq -d)"
  if [[ -n "$dupes" ]]; then
    fail "RUST_TARGET_DUPLICATE_REGISTRATION" \
         "Binary registered more than once in REQUIRED_LITESVM_BINARIES:" \
         "$(printf '%s ' $dupes)"
  fi

  # ── 2. Discover every LiteSVM binary on disk ────────────────────────────────
  local discovered=() f base
  while IFS= read -r f; do
    [[ -n "$f" ]] || continue
    base="$(basename "$f" .rs)"
    discovered+=("$base")
  done < <(find "$LITESVM_TEST_DIR" -maxdepth 1 -name 'litesvm_*.rs' -type f 2>/dev/null | sort)

  dim "  Discovered on disk : ${#discovered[@]} binaries"
  dim "  Registered         : ${#names[@]} binaries"
  echo ""

  # ── 3. REGISTERED -> EXECUTED: manifest entry missing from disk ─────────────
  for name in "${names[@]}"; do
    if [[ ! -f "${LITESVM_TEST_DIR}/${name}.rs" ]]; then
      fail "RUST_TARGET_MISSING_FROM_DISK" \
           "Registered binary has no source file: ${LITESVM_TEST_DIR}/${name}.rs" \
           "A required security target was deleted or renamed."
    fi
  done

  # ── 4. REQUIRED -> REGISTERED: discovered file missing from manifest ────────
  for base in "${discovered[@]:-}"; do
    [[ -n "$base" ]] || continue
    local found=0
    for name in "${names[@]}"; do
      [[ "$base" == "$name" ]] && found=1 && break
    done
    if [[ "$found" -eq 0 ]]; then
      fail "RUST_TARGET_UNREGISTERED" \
           "Discovered LiteSVM binary is absent from REQUIRED_LITESVM_BINARIES: ${base}" \
           "A new security target would silently fall outside the run."
    fi
  done

  # ── 5. Static count drift: manifest count vs. #[ignore] count in source ─────
  for entry in "${REQUIRED_LITESVM_BINARIES[@]}"; do
    name="${entry%%:*}"
    count="${entry##*:}"
    local src="${LITESVM_TEST_DIR}/${name}.rs"
    [[ -f "$src" ]] || continue
    local actual
    actual="$(grep -c '^[[:space:]]*#\[ignore\]' "$src" || true)"
    if [[ "$actual" != "$count" ]]; then
      fail "RUST_INVENTORY_COUNT_DRIFT" \
           "${src}: source declares ${actual} #[ignore]d tests, inventory says ${count}." \
           "Update REQUIRED_LITESVM_BINARIES in the same change that alters the suite."
    fi
  done

  if [[ "$FAILURES" -ne 0 ]]; then
    return
  fi

  # ── 6. Build the cargo selector FROM THE DISCOVERED SET ─────────────────────
  # Discovery is the source of truth, so the executed set cannot drift from disk.
  local selector=()
  for base in "${discovered[@]}"; do
    selector+=(--test "$base")
  done
  dim "  Selector: cargo test -p ${CARGO_PACKAGE} ${selector[*]} -- --ignored --nocapture"
  echo ""

  # ── 7. The SBF artifact must already exist in THIS job ──────────────────────
  # Every LiteSVM loader reads target/deploy/shielded_pool_anchor.so directly, so
  # the tests are only meaningful against the artifact the same job just built.
  if [[ ! -f "$SBF_ARTIFACT" ]]; then
    fail "SBF_ARTIFACT_MISSING" \
         "${SBF_ARTIFACT} not found." \
         "Run 'anchor build' in this job before the inventory gate."
    return
  fi
  dim "  SBF artifact: ${SBF_ARTIFACT} ($(wc -c < "$SBF_ARTIFACT") bytes)"
  echo ""

  # ── 8. Execute per binary and assert each passed count ──────────────────────
  # Executing one binary at a time makes per-binary attribution exact rather than
  # depending on interleaved combined output.
  local log rc passed
  for entry in "${REQUIRED_LITESVM_BINARIES[@]}"; do
    name="${entry%%:*}"
    count="${entry##*:}"
    log="$(mktemp)"
    rc=0
    cargo test -p "$CARGO_PACKAGE" --test "$name" -- --ignored --nocapture >"$log" 2>&1 || rc=$?
    if [[ "$rc" -ne 0 ]]; then
      fail "RUST_TARGET_EXECUTION_FAILED" \
           "cargo test --test ${name} exited ${rc}." \
           "$(tail -20 "$log")"
      rm -f "$log"
      continue
    fi
    # "test result: ok. N passed; 0 failed; ..."
    passed="$(sed -n 's/^test result: ok\. \([0-9]\+\) passed;.*/\1/p' "$log" | tail -1)"
    if [[ -z "$passed" ]]; then
      fail "RUST_TARGET_NOT_EXECUTED" \
           "${name}: no 'test result: ok.' summary line was produced." \
           "The target did not execute."
    elif [[ "$passed" != "$count" ]]; then
      fail "RUST_INVENTORY_COUNT_DRIFT" \
           "${name}: executed ${passed} ignored tests, inventory requires ${count}."
    else
      green "  ✓ ${name}: ${passed} ignored tests passed (inventory ${count})"
    fi
    rm -f "$log"
  done
}

# ══════════════════════════════════════════════════════════════════════════════
# TYPESCRIPT SECURITY-SUITE INVENTORY  (contract §4.2.2)
# ══════════════════════════════════════════════════════════════════════════════

# Authoritative literal inventory: "<suite path>|<phase>|<disposition>".
#
# Exactly the eight suites of contract §4.2.2.  Nothing is admitted without a
# named security assertion recorded in that section.
#
# The `phase` field records which unit INTRODUCED the suite; it no longer
# softens enforcement.  S12 has landed, so all eight suites exist on disk and
# every one is required, executed and live-checked.  The former PENDING
# allowance for the four s12 entries is RETIRED: a missing required suite is now
# a hard failure whichever unit created it.  This strictly strengthens the gate.
REQUIRED_TS_SECURITY_SUITES=(
  "tests/zk_deposit_note_bind_input.ts|s12|NEW"
  "tests/zk_deposit_note_bind_artifacts.ts|s12|NEW"
  "tests/zk_deposit_note_bind_instruction.ts|s12|NEW"
  "tests/zk_deposit_note_bind_parity.ts|s12|NEW"
  "tests/zk_public_inputs_shape.ts|s3|MODIFIED"
  "tests/zk_vk_parser_shape.ts|s3|MODIFIED"
  "tests/zk_withdraw_instruction.ts|s3|MODIFIED"
  "tests/ops_verify_zk_artifacts.ts|s3|MODIFIED"
)

# Bounded discovery family — the one naming family this milestone introduces.
# Deliberately NOT every tests/*.ts: the contract forbids that heuristic.
TS_DISCOVERY_GLOB='tests/zk_deposit_note_bind_*.ts'

NPM_EXECUTION_SCRIPT="test:zk-indexer"

mode_typescript() {
  yellow "▸ TypeScript security-suite inventory"
  echo ""

  if ! command -v node >/dev/null 2>&1; then
    red "node is required for the typescript mode (it parses package.json and"
    red "the registered suites). This mode runs only in the Node-capable host job."
    exit 1
  fi

  # ── Comment- and string-safe liveness probe ─────────────────────────────────
  # Written once per invocation, outside the repository, and removed at the end.
  # It uses the repository's own TypeScript compiler - a devDependency already
  # installed by `npm ci` in this job - so this is not a hand-rolled parser.
  # In the TypeScript AST comments are trivia and a string literal is not a call
  # expression, so neither can be mistaken for a test registration.
  local probe
  probe="$(mktemp)"
  cat >"$probe" <<'TS_LIVENESS_PROBE_EOF'
"use strict";
// Decide whether a suite registers at least one executable test.
//   exit 0 + count on stdout  at least one live registration
//   exit 2                    parsed cleanly, zero live registrations (stale)
//   exit 3                    could not load the compiler, or read/parse the file
const fs = require("fs");

// The probe file lives outside the repository, so resolve the compiler
// explicitly from the repository root (the checker cd's there before invoking
// node) rather than from the probe's own directory.
let ts;
try {
  ts = require(require.resolve("typescript", { paths: [process.cwd()] }));
} catch (e) {
  console.error("cannot load the typescript compiler from " + process.cwd() + ": " + e.message);
  process.exit(3);
}

const file = process.argv[2];
let text;
try {
  text = fs.readFileSync(file, "utf8");
} catch (e) {
  console.error("cannot read " + file + ": " + e.message);
  process.exit(3);
}

let sf;
try {
  sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
} catch (e) {
  console.error("cannot parse " + file + ": " + e.message);
  process.exit(3);
}

// Syntax gate - this must run BEFORE any AST walk.
//
// TypeScript RECOVERS from syntax errors instead of throwing: createSourceFile
// returns a SourceFile carrying `parseDiagnostics`, and the recovered tree can
// still contain a live-shaped CallExpression. `it("broken", () => {` parses to
// diagnostic TS1005 yet still yields a recovered `it(...)` call. Walking that
// tree would accept a suite that Mocha cannot even load, so a file that does
// not parse is rejected here and never reaches the liveness count.
const parseDiagnostics = sf.parseDiagnostics;
if (!Array.isArray(parseDiagnostics)) {
  // This compiler build does not expose the collection. Fail closed rather than
  // walk a tree whose syntactic validity could not be established.
  console.error(
    "typescript " + ts.version + " did not expose parse diagnostics; refusing to " +
    "accept " + file + " as live without a syntax check");
  process.exit(3);
}
if (parseDiagnostics.length > 0) {
  const shown = parseDiagnostics.slice(0, 3).map(function (d) {
    let where = "";
    if (d.file && typeof d.start === "number") {
      const lc = d.file.getLineAndCharacterOfPosition(d.start);
      where = ":" + (lc.line + 1) + ":" + (lc.character + 1);
    }
    return "TS" + d.code + where + " " + ts.flattenDiagnosticMessageText(d.messageText, " ");
  });
  console.error(
    file + ": " + parseDiagnostics.length + " syntax error(s) - a suite that does " +
    "not parse cannot register a test: " + shown.join(" | "));
  process.exit(3);
}

// Supported live registration forms. `.skip`, `xit` and bare `describe` are
// deliberately excluded: they register no executable test.
const LIVE = new Set(["it", "test", "specify"]);
const LIVE_MODIFIER = new Set(["only"]);

// it(...) | test(...) | specify(...) | it.only(...) | test.only(...)
function liveCallee(expr) {
  if (ts.isIdentifier(expr)) {
    return LIVE.has(expr.text) ? expr.text : null;
  }
  if (ts.isPropertyAccessExpression(expr) && ts.isIdentifier(expr.expression)) {
    if (LIVE.has(expr.expression.text) && LIVE_MODIFIER.has(expr.name.text)) {
      return expr.expression.text + "." + expr.name.text;
    }
  }
  return null;
}

let count = 0;
(function walk(node) {
  if (ts.isCallExpression(node) && node.arguments.length >= 1 && liveCallee(node.expression)) {
    count += 1;
  }
  ts.forEachChild(node, walk);
})(sf);

if (count > 0) {
  process.stdout.write(String(count));
  process.exit(0);
}
process.exit(2);
TS_LIVENESS_PROBE_EOF

  # ── Read the authoritative execution surface ────────────────────────────────
  local cmd
  cmd="$(node -e '
    const pkg = require("./package.json");
    const s = (pkg.scripts || {})["'"$NPM_EXECUTION_SCRIPT"'"];
    if (typeof s !== "string") { process.exit(3); }
    process.stdout.write(s);
  ')" || {
    red "package.json has no string script \"${NPM_EXECUTION_SCRIPT}\"."
    exit 1
  }

  # Whole-token match: split the command on whitespace and compare exact equality,
  # so tests/withdraw.ts can never satisfy a requirement for tests/withdraw_zk.ts.
  local tokens=()
  read -r -a tokens <<<"$cmd"

  # token_count <path> — how many command tokens equal <path> exactly.
  token_count() {
    local want="$1" t n=0
    for t in "${tokens[@]}"; do
      [[ "$t" == "$want" ]] && n=$((n + 1))
    done
    printf '%s' "$n"
  }

  # ── 1. Inventory self-consistency: no duplicate registration ────────────────
  local paths=() entry path phase disp
  for entry in "${REQUIRED_TS_SECURITY_SUITES[@]}"; do
    paths+=("${entry%%|*}")
  done
  local dupes
  dupes="$(printf '%s\n' "${paths[@]}" | sort | uniq -d)"
  if [[ -n "$dupes" ]]; then
    fail "TS_SUITE_DUPLICATE_REGISTRATION" \
         "Suite registered more than once in REQUIRED_TS_SECURITY_SUITES:" \
         "$(printf '%s ' $dupes)"
  fi

  dim "  Registered suites : ${#paths[@]}"
  dim "  Execution surface : package.json scripts.${NPM_EXECUTION_SCRIPT}"
  echo ""

  # ── 2. REGISTERED -> EXECUTED, per entry ────────────────────────────────────
  local occurrences
  for entry in "${REQUIRED_TS_SECURITY_SUITES[@]}"; do
    path="${entry%%|*}"
    phase="$(printf '%s' "$entry" | cut -d'|' -f2)"
    disp="$(printf '%s' "$entry" | cut -d'|' -f3)"

    if [[ ! -f "$path" ]]; then
      fail "TS_SUITE_MISSING_FROM_DISK" \
           "Registered suite does not exist: ${path}" \
           "It is required (introduced by ${phase}, disposition ${disp})."
      continue
    fi

    # From here the file exists, so it is enforced in full regardless of phase.
    occurrences="$(token_count "$path")"
    if [[ "$occurrences" -eq 0 ]]; then
      fail "TS_SUITE_NOT_EXECUTED" \
           "Registered suite exists but is absent from scripts.${NPM_EXECUTION_SCRIPT}: ${path}" \
           "'npm run ${NPM_EXECUTION_SCRIPT}' would not run it, so CI would not gate it."
      continue
    fi
    if [[ "$occurrences" -gt 1 ]]; then
      fail "TS_SUITE_DUPLICATE_REGISTRATION" \
           "Suite occurs ${occurrences} times in scripts.${NPM_EXECUTION_SCRIPT}: ${path}" \
           "It must appear exactly once."
      continue
    fi

    # Liveness: a registered suite reduced to a re-export, or one whose only
    # apparent tests are commented out or inside string literals, is executed but
    # registers nothing. This is decided on the TypeScript AST, never on raw text.
    local live_rc=0 live_out=""
    live_out="$(node "$probe" "$path" 2>&1)" || live_rc=$?
    case "$live_rc" in
      0)
        green "  ✓ ${path}: registered, executed exactly once, live — ${live_out} test(s) (${phase}/${disp})"
        ;;
      2)
        fail "TS_SUITE_STALE_REGISTRATION" \
             "Registered suite registers no executable test: ${path}" \
             "It is on disk and executed but asserts nothing (comments and string" \
             "literals do not count — the check is AST-based)."
        ;;
      *)
        # Fail closed: an unreadable/unparsable suite, or a missing TypeScript
        # compiler, must never be reported as live.
        fail "TS_SUITE_STALE_REGISTRATION" \
             "Could not prove ${path} registers an executable test (probe exit ${live_rc})." \
             "${live_out}"
        ;;
    esac
  done

  echo ""

  # ── 3. REQUIRED -> REGISTERED: bounded discovery ────────────────────────────
  local discovered_ts=() found
  while IFS= read -r path; do
    [[ -n "$path" ]] || continue
    discovered_ts+=("$path")
  done < <(find tests -maxdepth 1 -name 'zk_deposit_note_bind_*.ts' -type f 2>/dev/null | sort)

  dim "  Discovery family  : ${TS_DISCOVERY_GLOB} (${#discovered_ts[@]} on disk)"

  for path in "${discovered_ts[@]:-}"; do
    [[ -n "$path" ]] || continue
    found=0
    for entry in "${REQUIRED_TS_SECURITY_SUITES[@]}"; do
      [[ "${entry%%|*}" == "$path" ]] && found=1 && break
    done
    if [[ "$found" -eq 0 ]]; then
      fail "TS_SUITE_UNREGISTERED" \
           "Suite in the mandatory security naming family is not registered: ${path}" \
           "Add it to REQUIRED_TS_SECURITY_SUITES and to scripts.${NPM_EXECUTION_SCRIPT} in the same change."
    fi
  done

  if [[ "${#discovered_ts[@]}" -eq 0 ]]; then
    dim "  · discovery family is empty — correct until S12 creates its NEW suites"
  fi

  rm -f "$probe"
}

# ══════════════════════════════════════════════════════════════════════════════
# Dispatch — mandatory mode, fail closed
# ══════════════════════════════════════════════════════════════════════════════

usage() {
  red "Usage: $0 <rust|typescript>"
  red ""
  red "The mode argument is mandatory; there is no default mode."
  red "  rust        LiteSVM security-target inventory + execution (no Node)"
  red "  typescript  TypeScript security-suite inventory (no test execution)"
}

if [ $# -ne 1 ]; then
  usage
  exit 1
fi

case "$1" in
  rust)       mode_rust ;;
  typescript) mode_typescript ;;
  *)
    red "Unknown mode: $1"
    echo ""
    usage
    exit 1
    ;;
esac

echo ""
if [[ "$FAILURES" -ne 0 ]]; then
  red "════════════════════════════════════════════════════════════════════"
  red "  SECURITY TEST INVENTORY FAILED — ${FAILURES} failure(s) in mode '$1'"
  red "════════════════════════════════════════════════════════════════════"
  exit 1
fi

green "  ✓ security test inventory passed in both directions (mode '$1')"
exit 0
