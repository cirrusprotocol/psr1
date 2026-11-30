#!/usr/bin/env bash
# Deploy the shielded pool program to Solana devnet.
#
# Pre-flight checks performed before any on-chain action:
#   1. solana-keygen, anchor, solana CLI are installed
#   2. Anchor CLI version is 1.0.1
#   3. Working tree has no uncommitted changes (git clean check)
#   4. Parity golden vectors are not stale (tests/fixtures/parity_vectors.json)
#   5. Rebuild without --features mock-verifier; remove any stale artifact first;
#      verify result with scripts/ops/check_deploy_artifact_not_mock.sh
#   6. Binary program ID matches declare_id! in source (E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq)
#   7. Upgrade authority keypair exists (keys/upgrade_authority.json)
#   8. Operator confirms deployment explicitly
#
# After deployment:
#   - Writes deployed program ID to generated/devnet_program_id.txt
#   - Prints manual instructions for updating Anchor.toml (does NOT modify Anchor.toml)
#
# Usage:
#   bash scripts/deploy_devnet.sh
#   bash scripts/deploy_devnet.sh --skip-git-check   # CI environments with clean workdir
#
# Requirements: solana CLI, anchor 1.0.1, keys/upgrade_authority.json

set -euo pipefail

# ---------------------------------------------------------------------------
# Color helpers
red()    { printf "\033[1;31m%s\033[0m\n" "$*"; }
yellow() { printf "\033[1;33m%s\033[0m\n" "$*"; }
green()  { printf "\033[1;32m%s\033[0m\n" "$*"; }
bold()   { printf "\033[1m%s\033[0m\n"    "$*"; }
cyan()   { printf "\033[1;36m%s\033[0m\n" "$*"; }

# ---------------------------------------------------------------------------
SKIP_GIT_CHECK=false
for arg in "$@"; do
  case "$arg" in
    --skip-git-check) SKIP_GIT_CHECK=true ;;
    *)
      red "Unknown argument: $arg"
      echo "Usage: $0 [--skip-git-check]"
      exit 1
      ;;
  esac
done

EXPECTED_PROGRAM_ID="E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq"
EXPECTED_ANCHOR_VERSION="anchor-cli 1.0.1"
SO_PATH="target/deploy/shielded_pool_anchor.so"
KEYPAIR_PATH="target/deploy/shielded_pool_anchor-keypair.json"
UPGRADE_AUTH_KEYPAIR="keys/upgrade_authority.json"
DEVNET_URL="https://api.devnet.solana.com"
GENERATED_DIR="generated"

FAIL=0

# ---------------------------------------------------------------------------
fail_check() {
  red "  ✗ $*"
  FAIL=$((FAIL + 1))
}

pass_check() {
  green "  ✓ $*"
}

# ---------------------------------------------------------------------------
echo ""
bold "════════════════════════════════════════════════════════════════════"
bold "  SHIELDED POOL DEVNET DEPLOYMENT — PRE-FLIGHT CHECKS"
bold "════════════════════════════════════════════════════════════════════"
echo ""

# ---------------------------------------------------------------------------
# Check 1: Required tools installed
yellow "▸ [1/8] Checking required tools..."

if command -v solana &>/dev/null; then
  SOLANA_VERSION=$(solana --version 2>&1 | head -1)
  pass_check "solana: $SOLANA_VERSION"
else
  fail_check "solana CLI not found in PATH"
fi

if command -v solana-keygen &>/dev/null; then
  pass_check "solana-keygen: present"
else
  fail_check "solana-keygen not found in PATH"
fi

if command -v anchor &>/dev/null; then
  pass_check "anchor: present"
else
  fail_check "anchor CLI not found in PATH"
fi

# ---------------------------------------------------------------------------
# Check 2: Anchor version must be exactly 1.0.1
yellow "▸ [2/8] Verifying Anchor CLI version..."

ACTUAL_ANCHOR_VERSION=$(anchor --version 2>&1 | head -1 || echo "unknown")
if [[ "$ACTUAL_ANCHOR_VERSION" == *"1.0.1"* ]]; then
  pass_check "Anchor version: $ACTUAL_ANCHOR_VERSION"
else
  fail_check "Anchor version mismatch: got '$ACTUAL_ANCHOR_VERSION', expected '$EXPECTED_ANCHOR_VERSION'"
  red "         Run: avm install 1.0.1 && avm use 1.0.1"
fi

# ---------------------------------------------------------------------------
# Check 3: Git working tree is clean
yellow "▸ [3/8] Checking git working tree..."

if [ "$SKIP_GIT_CHECK" = true ]; then
  yellow "  (skipped via --skip-git-check)"
elif ! command -v git &>/dev/null; then
  yellow "  (git not found — skipping)"
elif ! git rev-parse --is-inside-work-tree &>/dev/null 2>&1; then
  yellow "  (not a git repo — skipping)"
else
  DIRTY=$(git status --porcelain 2>/dev/null | grep -v '^??' || true)
  if [ -z "$DIRTY" ]; then
    COMMIT=$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")
    pass_check "Working tree clean. HEAD: $COMMIT"
  else
    fail_check "Working tree has uncommitted changes:"
    echo "$DIRTY" | while read -r line; do
      red "         $line"
    done
    red "         Commit or stash changes before deploying."
    red "         Use --skip-git-check only in CI with a clean checkout."
  fi
fi

# ---------------------------------------------------------------------------
# Check 4: Parity vectors are not stale
yellow "▸ [4/8] Checking parity golden vectors..."

PARITY_JSON="tests/fixtures/parity_vectors.json"
PARITY_TEST_TS="tests/parity_canonical.ts"

if [ ! -f "$PARITY_JSON" ]; then
  if [ -f "$PARITY_TEST_TS" ]; then
    fail_check "$PARITY_JSON not found"
    red "         Regenerate with:"
    red "           cargo run -p shielded-pool-interface --example parity_vectors \\"
    red "             > tests/fixtures/parity_vectors.json"
    red "         Then commit tests/fixtures/parity_vectors.json before deploying."
  else
    yellow "  ⚠ [SKIP] $PARITY_JSON not found and no parity harness detected — skipping"
  fi
elif command -v git &>/dev/null && git rev-parse --is-inside-work-tree &>/dev/null 2>&1; then
  if git diff --exit-code "$PARITY_JSON" &>/dev/null 2>&1; then
    pass_check "parity_vectors.json is committed and unmodified"
  else
    fail_check "parity_vectors.json has uncommitted changes — golden vectors may be stale"
    red "         Run: anchor run test_parity to verify, then commit the file"
  fi
else
  pass_check "parity_vectors.json exists (git check skipped)"
fi

# ---------------------------------------------------------------------------
# Check 5: Rebuild without mock-verifier features and verify artifact
#
# This step always rebuilds from source so that a stale mock-verifier artifact
# left by scripts/run_all_tests.sh can never reach devnet.  The stale artifact
# (if present) is removed before the rebuild so the resulting .so is
# unambiguously from this invocation.  The built artifact is then scanned by
# check_deploy_artifact_not_mock.sh before deployment proceeds.
yellow "▸ [5/8] Rebuilding without mock-verifier features..."
yellow "  (deploy always rebuilds to prevent stale mock-verifier artifacts from reaching devnet)"

MOCK_MARKER="target/deploy/.shielded_pool_anchor_mock_verifier_local_test_only"
if [ -f "$MOCK_MARKER" ]; then
  yellow "  ⚠ Mock-verifier marker found ($MOCK_MARKER)."
  yellow "    run_all_tests.sh left a mock-verifier artifact here. Removing marker."
  rm -f "$MOCK_MARKER"
fi

if [ -f "$SO_PATH" ]; then
  yellow "  Removing stale artifact: $SO_PATH"
  rm -f "$SO_PATH"
fi

yellow "  Running: anchor build"
anchor build || {
  red ""
  red "  anchor build failed. See output above. Deployment aborted."
  exit 1
}

if [ -f "$SO_PATH" ]; then
  SO_SIZE=$(wc -c < "$SO_PATH" | tr -d ' ')
  pass_check "Rebuilt: $SO_PATH (${SO_SIZE} bytes)"
else
  red "  anchor build succeeded but $SO_PATH was not produced. Deployment aborted."
  exit 1
fi

yellow "  Running mock-verifier guard..."
bash scripts/ops/check_deploy_artifact_not_mock.sh "$SO_PATH" || {
  echo ""
  red "════════════════════════════════════════════════════════════════════"
  red "  Refusing to deploy: $SO_PATH appears to contain the withdraw_zk"
  red "  mock-verifier path."
  red "  Run \`anchor build\` without \`--features mock-verifier\` and retry."
  red "════════════════════════════════════════════════════════════════════"
  exit 1
}

# ---------------------------------------------------------------------------
# Check 6: Program ID consistency
yellow "▸ [6/8] Verifying program ID..."

if [ -f "$KEYPAIR_PATH" ] && command -v solana-keygen &>/dev/null; then
  ACTUAL_PROG_ID=$(solana-keygen pubkey "$KEYPAIR_PATH" 2>/dev/null || echo "unknown")
  if [ "$ACTUAL_PROG_ID" = "$EXPECTED_PROGRAM_ID" ]; then
    pass_check "Program ID matches: $ACTUAL_PROG_ID"
  else
    fail_check "Program ID mismatch:"
    red "         Keypair pubkey: $ACTUAL_PROG_ID"
    red "         Expected:       $EXPECTED_PROGRAM_ID"
    red "         declare_id! in lib.rs and Anchor.toml are out of sync with the deploy keypair."
  fi
else
  yellow "  (skipping — keypair not found or solana-keygen missing)"
fi

# ---------------------------------------------------------------------------
# Check 7: Upgrade authority keypair exists and matches on-chain authority (if program deployed)
yellow "▸ [7/8] Checking upgrade authority keypair..."

if [ -f "$UPGRADE_AUTH_KEYPAIR" ]; then
  UPGRADE_PUBKEY=$(solana-keygen pubkey "$UPGRADE_AUTH_KEYPAIR" 2>/dev/null || echo "unknown")
  pass_check "upgrade_authority: $UPGRADE_AUTH_KEYPAIR ($UPGRADE_PUBKEY)"

  # Cross-check: if the program is already deployed, verify the on-chain upgrade authority
  # matches the local keypair. Catches external authority transfers before they cause a
  # failed or misdirected deployment.
  if command -v solana &>/dev/null; then
    PROG_SHOW=$(solana program show "$EXPECTED_PROGRAM_ID" --url "$DEVNET_URL" 2>/dev/null || echo "")
    if [ -n "$PROG_SHOW" ]; then
      ON_CHAIN_AUTH=$(echo "$PROG_SHOW" | grep "^Authority:" | awk '{print $2}' || echo "")
      if [ -z "$ON_CHAIN_AUTH" ]; then
        yellow "  ⚠ Could not parse on-chain upgrade authority — verify manually:"
        yellow "    solana program show $EXPECTED_PROGRAM_ID --url $DEVNET_URL"
      elif [ "$ON_CHAIN_AUTH" = "$UPGRADE_PUBKEY" ]; then
        pass_check "On-chain upgrade authority matches local keypair ($ON_CHAIN_AUTH)"
      else
        fail_check "Upgrade authority MISMATCH — on-chain authority has changed"
        red "         On-chain:   $ON_CHAIN_AUTH"
        red "         Local key:  $UPGRADE_PUBKEY"
        red "         The program's upgrade authority was modified outside this script."
        red "         Investigate before deploying. See docs/SECURITY_MODEL.md §10."
      fi
    else
      yellow "  (program not yet on-chain — on-chain upgrade authority check skipped)"
    fi
  fi
else
  fail_check "$UPGRADE_AUTH_KEYPAIR not found"
  red "         Run: bash scripts/bootstrap_alpha_wallets.sh"
  red "         Or copy your existing upgrade authority keypair to $UPGRADE_AUTH_KEYPAIR"
fi

# ---------------------------------------------------------------------------
# Check 8: Upgrade authority has devnet SOL
yellow "▸ [8/8] Checking upgrade authority devnet balance..."

if [ -f "$UPGRADE_AUTH_KEYPAIR" ] && command -v solana &>/dev/null; then
  UPGRADE_PUBKEY=$(solana-keygen pubkey "$UPGRADE_AUTH_KEYPAIR" 2>/dev/null || echo "unknown")
  BALANCE_OUTPUT=$(solana balance "$UPGRADE_PUBKEY" --url "$DEVNET_URL" 2>/dev/null || echo "error")
  if [[ "$BALANCE_OUTPUT" == *"error"* ]] || [[ "$BALANCE_OUTPUT" == *"0 SOL"* ]]; then
    yellow "  ⚠ Balance: $BALANCE_OUTPUT (may be insufficient)"
    yellow "    Deployment requires ~2-3 SOL. Run:"
    yellow "    solana airdrop 2 $UPGRADE_PUBKEY --url devnet"
  else
    pass_check "Balance: $BALANCE_OUTPUT"
  fi
else
  yellow "  (skipping — keypair not found or solana CLI missing)"
fi

# ---------------------------------------------------------------------------
# Abort if any checks failed
echo ""
if [ $FAIL -gt 0 ]; then
  red "════════════════════════════════════════════════════════════════════"
  red "  PRE-FLIGHT FAILED: $FAIL check(s) failed. Deployment aborted."
  red "  Fix the issues above before proceeding."
  red "════════════════════════════════════════════════════════════════════"
  exit 1
fi

green "════════════════════════════════════════════════════════════════════"
green "  All pre-flight checks passed."
green "════════════════════════════════════════════════════════════════════"
echo ""

# ---------------------------------------------------------------------------
# Warning banner
red "════════════════════════════════════════════════════════════════════"
red "  DEPLOYING TO SOLANA DEVNET"
red "════════════════════════════════════════════════════════════════════"
yellow ""
yellow "  Network:           Solana devnet ($DEVNET_URL)"
yellow "  Program ID:        $EXPECTED_PROGRAM_ID"
if [ -f "$UPGRADE_AUTH_KEYPAIR" ]; then
  UPGRADE_PUBKEY=$(solana-keygen pubkey "$UPGRADE_AUTH_KEYPAIR")
  yellow "  Upgrade authority: $UPGRADE_PUBKEY"
fi
yellow "  Binary:            $SO_PATH"
if command -v sha256sum &>/dev/null; then
  LOCAL_SHA=$(sha256sum "$SO_PATH" 2>/dev/null | awk '{print $1}')
elif command -v shasum &>/dev/null; then
  LOCAL_SHA=$(shasum -a 256 "$SO_PATH" 2>/dev/null | awk '{print $1}')
else
  LOCAL_SHA=""
fi
if [ -n "$LOCAL_SHA" ]; then
  yellow "  .so SHA-256:       $LOCAL_SHA"
  yellow "  Compare this against the release snapshot before confirming."
else
  yellow "  .so SHA-256:       (sha256sum not available — verify manually)"
fi
yellow ""
red "  If this program has already been deployed, this is an UPGRADE."
red "  Existing on-chain state (pool_state, verifier_config) remains."
red "  If state.rs struct layouts changed, run the migration procedure"
red "  before resuming operations. See docs/DEVNET_UPGRADE_RUNBOOK.md."
yellow ""
yellow "  DEVNET ONLY. Unaudited. No real funds."
yellow ""
red "════════════════════════════════════════════════════════════════════"
echo ""

# ---------------------------------------------------------------------------
# Require explicit confirmation
read -rp "$(printf '\033[1;33mType exactly \033[1;31m"DEPLOY TO DEVNET"\033[1;33m to confirm, or anything else to abort: \033[0m')" answer
echo ""

if [ "$answer" != "DEPLOY TO DEVNET" ]; then
  yellow "Confirmation not received. Aborting — no on-chain action taken."
  exit 1
fi

# ---------------------------------------------------------------------------
# Deploy
echo ""
yellow "▸ Deploying..."
echo ""

DEPLOY_OUTPUT=$(
  ANCHOR_WALLET="$UPGRADE_AUTH_KEYPAIR" \
  anchor program deploy \
    --provider.cluster "$DEVNET_URL" \
    --program-keypair "$KEYPAIR_PATH" \
    --provider.wallet "$UPGRADE_AUTH_KEYPAIR" \
  2>&1
) || {
  echo "$DEPLOY_OUTPUT"
  red ""
  red "Deploy failed. Check output above."
  exit 1
}

echo "$DEPLOY_OUTPUT"

# ---------------------------------------------------------------------------
# Extract deployed program ID from output
DEPLOYED_ID=$(echo "$DEPLOY_OUTPUT" | grep -Eo 'Program Id: [A-Za-z0-9]{32,44}' | awk '{print $3}' | head -1 || echo "")

if [ -z "$DEPLOYED_ID" ]; then
  yellow "⚠ Could not extract deployed program ID from anchor output."
  yellow "  Verify on-chain: solana program show $EXPECTED_PROGRAM_ID --url devnet"
  DEPLOYED_ID="$EXPECTED_PROGRAM_ID"
fi

# ---------------------------------------------------------------------------
# Write generated/devnet_program_id.txt
mkdir -p "$GENERATED_DIR"
echo "$DEPLOYED_ID" > "$GENERATED_DIR/devnet_program_id.txt"
green "✓ Deployed program ID written to: $GENERATED_DIR/devnet_program_id.txt"

# ---------------------------------------------------------------------------
# Print manual Anchor.toml instructions (do NOT modify Anchor.toml)
echo ""
bold "════════════════════════════════════════════════════════════════════"
bold "  POST-DEPLOYMENT STEPS"
bold "════════════════════════════════════════════════════════════════════"
echo ""
yellow "1. Verify deployed binary — prefix must match your local build (program data may be extended):"
cyan "   solana program dump $DEPLOYED_ID downloaded.so --url $DEVNET_URL"
cyan "   LOCAL_SIZE=\$(wc -c < $SO_PATH)"
cyan "   cmp -n \"\$LOCAL_SIZE\" downloaded.so $SO_PATH && echo PREFIX_MATCH=YES"
cyan "   head -c \"\$LOCAL_SIZE\" downloaded.so > downloaded.trimmed.so"
cyan "   sha256sum downloaded.trimmed.so $SO_PATH"
if [ -n "${LOCAL_SHA:-}" ]; then
  yellow "   Both trimmed lines must show: $LOCAL_SHA"
else
  yellow "   Both lines must show identical hashes."
fi
yellow "   downloaded.so may be larger if program data was extended after deploy;"
yellow "   trailing zero-bytes beyond the program payload are normal and can be ignored."
red "   If the prefix does not match (cmp fails), the deployed binary was not from this build. Stop and investigate."
echo ""
yellow "2. Verify deployment metadata:"
cyan "   solana program show $DEPLOYED_ID --url $DEVNET_URL"
echo ""
yellow "3. If your Anchor.toml [programs.devnet] needs updating, apply manually:"
echo ""
cyan "   [programs.devnet]"
cyan "   shielded_pool_anchor = \"$DEPLOYED_ID\""
echo ""
red "   DO NOT let scripts auto-modify Anchor.toml — this is intentional."
red "   Make this change manually to keep deployment state explicit."
echo ""
yellow "4. Initialize the protocol (first deploy only):"
cyan "   ANCHOR_PROVIDER_URL=$DEVNET_URL \\"
cyan "   ANCHOR_WALLET=keys/admin.json \\"
cyan "   npx ts-node scripts/private_alpha_demo.ts --debug"
echo ""
yellow "5. Smoke test:"
cyan "   ANCHOR_PROVIDER_URL=$DEVNET_URL \\"
cyan "   ANCHOR_WALLET=keys/admin.json \\"
cyan "   npx ts-node scripts/private_alpha_demo.ts --reuse-state --use-payer-as-relayer --debug"
echo ""
yellow "See docs/DEVNET_ALPHA_RUNBOOK.md for full operator procedures."
echo ""
green "Deployment complete."
echo ""
