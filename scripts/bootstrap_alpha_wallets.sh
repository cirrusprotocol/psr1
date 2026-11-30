#!/usr/bin/env bash
# Bootstrap operator keypairs for the shielded pool devnet alpha.
#
# Creates the following key hierarchy under keys/:
#
#   keys/
#     upgrade_authority.json      Program upgrade authority (holds upgrade BPF auth)
#     admin.json                  Protocol admin_authority (set permanently at initializeConfig)
#     relayer_treasury.json       Default relayer keypair for demo/smoke scripts
#     committee_keys/
#       verifier_1.json           Verifier committee member 1
#       verifier_2.json           Verifier committee member 2
#       verifier_3.json           Verifier committee member 3
#
# IMPORTANT:
#   - upgrade_authority MUST match the keypair used for `anchor program deploy`
#   - admin MUST be the signer of `initializeConfig` — this role is PERMANENT
#   - verifier keys are the Ed25519 public keys registered in VerifierConfig
#   - BACK UP keys/ before using devnet — loss of upgrade_authority or admin is unrecoverable
#
# Usage:
#   bash scripts/bootstrap_alpha_wallets.sh          # interactive (prompts before generating)
#   bash scripts/bootstrap_alpha_wallets.sh --force  # overwrite existing keys/ (DANGEROUS)
#
# Requirements: solana-keygen in PATH

set -euo pipefail

# ---------------------------------------------------------------------------
# Color helpers
red()    { printf "\033[1;31m%s\033[0m\n" "$*"; }
yellow() { printf "\033[1;33m%s\033[0m\n" "$*"; }
green()  { printf "\033[1;32m%s\033[0m\n" "$*"; }
bold()   { printf "\033[1m%s\033[0m\n"    "$*"; }
cyan()   { printf "\033[1;36m%s\033[0m\n" "$*"; }

# ---------------------------------------------------------------------------
FORCE=false
for arg in "$@"; do
  case "$arg" in
    --force) FORCE=true ;;
    *)
      red "Unknown argument: $arg"
      echo "Usage: $0 [--force]"
      exit 1
      ;;
  esac
done

KEYS_DIR="keys"
COMMITTEE_DIR="$KEYS_DIR/committee_keys"

# ---------------------------------------------------------------------------
# Guard: refuse to overwrite without --force
if [ -d "$KEYS_DIR" ] && [ "$FORCE" = false ]; then
  red "════════════════════════════════════════════════════════════════════"
  red "  ERROR: keys/ already exists."
  red ""
  red "  Overwriting keypairs is irreversible. If you have deployed with"
  red "  upgrade_authority.json or initialized the protocol with admin.json,"
  red "  generating new keys WILL lock you out of the program upgrade path"
  red "  and admin operations."
  red ""
  red "  If you genuinely want to regenerate all keys (fresh alpha setup):"
  red "    bash scripts/bootstrap_alpha_wallets.sh --force"
  red ""
  red "  Back up any existing keys before proceeding."
  red "════════════════════════════════════════════════════════════════════"
  exit 1
fi

# ---------------------------------------------------------------------------
# Safety check: solana-keygen must be installed
if ! command -v solana-keygen &>/dev/null; then
  red "solana-keygen not found in PATH."
  red "Install Solana CLI: sh -c \"\$(curl -sSfL https://release.anza.xyz/stable/install)\""
  exit 1
fi

# ---------------------------------------------------------------------------
# Warning banner
echo ""
red "════════════════════════════════════════════════════════════════════"
red "  ALPHA WALLET BOOTSTRAP — READ BEFORE PROCEEDING"
red "════════════════════════════════════════════════════════════════════"
yellow ""
yellow "  This script will generate 6 keypairs under keys/:"
yellow "    upgrade_authority.json  (program upgrade BPF authority)"
yellow "    admin.json              (permanent protocol admin_authority)"
yellow "    relayer_treasury.json   (default relayer for demo scripts)"
yellow "    committee_keys/verifier_1.json"
yellow "    committee_keys/verifier_2.json"
yellow "    committee_keys/verifier_3.json"
yellow ""
red "  CRITICAL WARNINGS:"
red ""
red "  1. upgrade_authority.json is the ONLY keypair that can upgrade the"
red "     on-chain program after deployment. If you lose it, the program"
red "     binary is frozen forever (no patches, no fixes)."
red ""
red "  2. admin.json becomes the PERMANENT admin_authority when you run"
red "     initializeConfig. There is no transfer mechanism. If you lose it,"
red "     you cannot pause, unpause, or rotate verifiers. The only recovery"
red "     is a program upgrade — which requires upgrade_authority."
red ""
red "  3. These keypairs contain SECRET KEYS. Treat keys/ like a password"
red "     vault. Do NOT commit keys/ to git (it is in .gitignore)."
red ""
red "  4. This script does NOT deploy or initialize anything. It only"
red "     generates keypairs. Deployment is a separate step."
red ""
yellow "  DEVNET ONLY. Do not use real funds with this protocol."
yellow "  This code is unaudited."
yellow ""
red "════════════════════════════════════════════════════════════════════"
echo ""

# ---------------------------------------------------------------------------
# Require explicit confirmation
read -rp "$(printf '\033[1;33mType exactly \033[1;31m"GENERATE KEYS"\033[1;33m to confirm, or anything else to abort: \033[0m')" answer
echo ""

if [ "$answer" != "GENERATE KEYS" ]; then
  yellow "Confirmation not received. Aborting — no files written."
  exit 1
fi

# ---------------------------------------------------------------------------
# Create directories
mkdir -p "$COMMITTEE_DIR"

# ---------------------------------------------------------------------------
# Generate keypairs (no passphrase, no bip39 mnemonic)
generate_key() {
  local path="$1"
  local label="$2"

  if [ -f "$path" ] && [ "$FORCE" = false ]; then
    # Should not reach here after the guard above, but be defensive
    red "  SKIP (already exists): $path"
    return
  fi

  solana-keygen new --no-bip39-passphrase --silent --outfile "$path"
  chmod 600 "$path"
  local pubkey
  pubkey=$(solana-keygen pubkey "$path")
  green "  ✓ $label"
  cyan  "      path:   $path"
  cyan  "      pubkey: $pubkey"
  echo ""
}

echo ""
bold "Generating keypairs..."
echo ""

generate_key "$KEYS_DIR/upgrade_authority.json"  "upgrade_authority"
generate_key "$KEYS_DIR/admin.json"               "admin"
generate_key "$KEYS_DIR/relayer_treasury.json"    "relayer_treasury"
generate_key "$COMMITTEE_DIR/verifier_1.json"     "verifier_1"
generate_key "$COMMITTEE_DIR/verifier_2.json"     "verifier_2"
generate_key "$COMMITTEE_DIR/verifier_3.json"     "verifier_3"

# ---------------------------------------------------------------------------
# Print public key summary table
echo ""
bold "════════════════════════════════════════════════════════════════════"
bold "  KEYPAIR SUMMARY"
bold "════════════════════════════════════════════════════════════════════"
printf "  %-30s  %s\n" "Role" "Public Key"
printf "  %-30s  %s\n" "----" "----------"

for role_path in \
  "upgrade_authority:$KEYS_DIR/upgrade_authority.json" \
  "admin:$KEYS_DIR/admin.json" \
  "relayer_treasury:$KEYS_DIR/relayer_treasury.json" \
  "verifier_1:$COMMITTEE_DIR/verifier_1.json" \
  "verifier_2:$COMMITTEE_DIR/verifier_2.json" \
  "verifier_3:$COMMITTEE_DIR/verifier_3.json"; do
  role="${role_path%%:*}"
  path="${role_path##*:}"
  pubkey=$(solana-keygen pubkey "$path")
  printf "  %-30s  %s\n" "$role" "$pubkey"
done

echo ""
bold "════════════════════════════════════════════════════════════════════"
echo ""

# ---------------------------------------------------------------------------
# Post-generation instructions
yellow "Next steps:"
yellow ""
yellow "  1. Back up keys/ immediately. Loss of any key is unrecoverable."
yellow ""
yellow "     Storage priority — keys carry different risk levels:"
yellow ""
yellow "     upgrade_authority.json  ← HIGHEST BLAST RADIUS."
yellow "                               Whoever holds this key can replace the"
yellow "                               program binary and bypass all on-chain"
yellow "                               controls (attestation, pause, replay)."
yellow "                               Store it separately from all other keys."
yellow "                               Prefer offline or hardware-protected"
yellow "                               storage. Do not leave it in your routine"
yellow "                               operator environment when not deploying."
yellow ""
yellow "     admin.json              ← HIGH. Permanent admin_authority. Needed"
yellow "                               for verifier rotation, pause/unpause."
yellow "                               Back up carefully — loss is permanent."
yellow ""
yellow "     verifier_*.json         ← Operational. Needed for attestation."
yellow "     relayer_treasury.json   ← Operational. Needed for demo scripts."
yellow ""
yellow "     All keys are in keys/ (gitignored). Back up to encrypted storage,"
yellow "     a password manager, or a hardware wallet import."
yellow ""
yellow "  2. Fund upgrade_authority and admin with devnet SOL:"
yellow "     solana airdrop 2 \$(solana-keygen pubkey keys/upgrade_authority.json) --url devnet"
yellow "     solana airdrop 1 \$(solana-keygen pubkey keys/admin.json) --url devnet"
yellow ""
yellow "  3. Use bash scripts/deploy_devnet.sh for deployment — it enforces"
yellow "     keys/upgrade_authority.json automatically. Do not set ANCHOR_WALLET"
yellow "     to admin.json when running anchor program deploy manually — that"
yellow "     will fail with UpgradeAuthorityMismatch."
yellow ""
yellow "  4. Do NOT run 'anchor run admin -- --rotate' on devnet. This generates"
yellow "     ephemeral verifier keys and leaves the protocol in an unattestable"
yellow "     state after the script exits. Use verifier keys from this bootstrap"
yellow "     and call updateVerifierConfig directly."
yellow ""
yellow "  5. Choose your threshold carefully when running init_devnet.ts."
yellow "     The default is threshold=1 (any single verifier key authorizes"
yellow "     withdrawals). Options and their implications:"
yellow ""
yellow "     threshold=1  ← Any single verifier key can authorize withdrawals."
yellow "                    Simplest for single-operator alpha. Key compromise"
yellow "                    equals full pool compromise."
yellow ""
yellow "     threshold=2  ← Requires 2 of the 3 generated keys to sign."
yellow "                    Safer if keys are distributed to independent parties."
yellow "                    Still single-operator risk if all keys are on the"
yellow "                    same machine — threshold only helps with independent"
yellow "                    key holders."
yellow ""
yellow "     Example: npx ts-node scripts/ops/init_devnet.ts --threshold 2"
yellow ""
yellow "     See docs/DEVNET_ALPHA_RUNBOOK.md §5.4 for full guidance."
echo ""
green "Bootstrap complete. See docs/DEVNET_ALPHA_RUNBOOK.md for deployment steps."
echo ""
