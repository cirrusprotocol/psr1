#!/usr/bin/env ts-node
/**
 * scripts/ops/shared_pool_status_devnet.ts
 *
 * Read-only status / readiness for the shared Cirrus devnet alpha pool.
 *
 * Prints the public shared-pool profile (program, pool, config, and note-tree
 * PDAs, default denomination and fee) and — unless --offline — reads the on-chain
 * verifier_config (read-only) to report the allowed-root count and, when an
 * --expected-root is supplied, whether that root is present in that list. Since
 * S12 that list governs `private_claim` and the non-ZK committee `withdraw`
 * only; it is NOT the `withdraw_zk` readiness signal. `withdraw_zk` readiness is
 * canonical-ring membership, which a successful deposit establishes on its own.
 *
 * This script is strictly read-only:
 *   - Requires no wallet and reads no keypairs (it does not touch ANCHOR_WALLET).
 *   - Opens at most one read-only RPC connection and calls getAccountInfo only.
 *   - Sends no transactions and constructs no deposit / withdraw / submit command.
 *   - Never submits roots. Since S12 there is nothing to submit: `withdraw_zk`
 *     accepts a root only if the program itself computed it into
 *     `note_tree_state.recent_roots`, which happens automatically the moment a
 *     deposit succeeds.
 *
 * IMPORTANT (S12): the `--expected-root` check below reads `config.allowed_roots`,
 * which is NO LONGER the authority for ZK withdrawals. It remains meaningful for
 * `private_claim` and the non-ZK committee `withdraw` path only. To confirm a
 * root can actually authorize a `withdraw_zk`, check the canonical ring with
 * `scripts/ops/devnet_doctor.ts` instead.
 *
 * Root presence is not ZK proof verification. It only confirms the root is
 * registered in the on-chain allowed_roots list.
 *
 * Usage:
 *   npx ts-node scripts/ops/shared_pool_status_devnet.ts [--offline] \
 *     [--expected-root <64-hex>] [--commitment confirmed] [--json]
 *
 * Exit codes:
 *   0  Offline print, OR config exists and (no expected root, or root present)
 *   1  Malformed arguments, config missing / query failed, or expected root absent
 */

import { Connection, Commitment, PublicKey } from "@solana/web3.js";
import {
  CIRRUS_DEVNET_ALPHA_PROFILE,
  CirrusDevnetAlphaProfile,
} from "./cirrus_devnet_alpha_profile";
import {
  runInspect,
  validateRootHex,
  InspectDeps,
  VerifierConfigSummary,
} from "./inspect_allowed_roots_devnet";

const BANNER =
  "Devnet only. Unaudited. Not for real funds. No privacy guarantee.";

// ── Types ──────────────────────────────────────────────────────────────────────

export interface StatusArgs {
  expectedRoot?: string;
  commitment: "processed" | "confirmed" | "finalized";
  offline: boolean;
  json: boolean;
  /** Optional devnet RPC override; when omitted the profile RPC is used. */
  rpcUrl?: string;
}

export interface SharedPoolStatus {
  profile: string;
  rpc: string;
  programId: string;
  poolPda: string;
  configPda: string;
  noteTreePda: string;
  defaultDenomination: number;
  defaultFee: number;
  /**
   * Root submission model for the paths that still consult
   * `config.allowed_roots`: `private_claim` and the non-ZK `withdraw`.
   * Still operator-managed for those.
   */
  rootSubmission: "operator-managed";
  /**
   * S12: the root authority for value-moving ZK withdrawals. `withdraw_zk` reads
   * only the program-maintained `note_tree_state.recent_roots` ring, never
   * `config.allowed_roots`, so `expectedRootPresent` below is NOT a withdraw_zk
   * readiness signal. Inspect the ring with scripts/ops/devnet_doctor.ts.
   */
  zkRootAuthority: "program-canonical-ring";
  offline: boolean;
  // network-derived (only when online and the config was readable)
  configExists?: boolean;
  paused?: boolean;
  allowedRootCount?: number;
  maxRoots?: number;
  expectedRoot?: string;
  /**
   * Membership in `config.allowed_roots`. Governs `private_claim` and the non-ZK
   * `withdraw` path ONLY — since S12 it is NOT a withdraw_zk readiness signal.
   */
  expectedRootPresent?: boolean;
  /** S12: membership in the program-maintained canonical `recent_roots` ring. */
  canonicalRootPresent?: boolean;
  /** S12: leaves admitted in the current canonical epoch. */
  canonicalLeafCount?: number;
  /** S12: why the canonical check failed, when it did. */
  canonicalRootNote?: string;
  /** Readiness to reach withdraw_zk --simulate for the given expected root. */
  ready?: boolean;
  // Root capacity diagnostics (derived from allowedRootCount/maxRoots).
  remainingRootSlots?: number;
  rootCapacityUsedPercent?: number;
  rootCapacitySeverity?: RootCapacitySeverity;
  rootCapacityWarning?: string;
  /** Human-readable note (offline, query error, or not-ready reason). */
  note?: string;
}

// ── Root capacity diagnostics (pure) ─────────────────────────────────────────────

export type RootCapacitySeverity = "ok" | "warning" | "critical";

/** Remaining-slot threshold at or below which capacity is reported as low. */
export const ROOT_CAPACITY_WARNING_THRESHOLD = 3;

export interface RootCapacity {
  remainingRootSlots: number;
  rootCapacityUsedPercent: number;
  rootCapacitySeverity: RootCapacitySeverity;
  rootCapacityWarning?: string;
}

/**
 * Evaluates on-chain allowed-root capacity. Pure and side-effect free.
 *
 * Severity:
 *   - critical  no slots remain (or capacity is unavailable/exhausted)
 *   - warning   ROOT_CAPACITY_WARNING_THRESHOLD or fewer slots remain
 *   - ok        otherwise
 *
 * SCOPE (S12): `config.allowed_roots` governs `private_claim` and the non-ZK
 * committee `withdraw` only. It does NOT gate `withdraw_zk`, whose authority is
 * the program-computed canonical ring. So exhausting this list never blocks a
 * tester from reaching `withdraw_zk`; it is an alpha operational warning about
 * the non-ZK paths, not a ZK readiness signal.
 */
export function evaluateRootCapacity(params: {
  allowedRootCount: number;
  maxRoots: number;
}): RootCapacity {
  const used = Math.max(0, params.allowedRootCount);
  const max = params.maxRoots;

  if (!Number.isFinite(max) || max <= 0) {
    return {
      remainingRootSlots: 0,
      rootCapacityUsedPercent: 100,
      rootCapacitySeverity: "critical",
      rootCapacityWarning:
        `Root capacity unavailable: maxRoots=${String(max)}. ` +
        `No root slots can be reported; treat as exhausted.`,
    };
  }

  // Clamp so an over-full list (used > max) reports safely as exhausted.
  const remaining = Math.max(0, max - used);
  const usedPercent = Math.min(100, Math.round((used / max) * 100));
  const slotPhrase =
    remaining === 1 ? "1 slot remains" : `${remaining} slots remain`;
  const usedLabel = `${used}/${max} allowed roots used; ${slotPhrase}`;

  if (remaining <= 0) {
    return {
      remainingRootSlots: 0,
      rootCapacityUsedPercent: usedPercent,
      rootCapacitySeverity: "critical",
      rootCapacityWarning:
        `Root capacity exhausted: ${usedLabel}. Operator root rotation or ` +
        `capacity policy is required before any further root can be added to ` +
        `config.allowed_roots (private_claim / non-ZK withdraw only). ` +
        `withdraw_zk is unaffected: it reads the canonical ring, not this list.`,
    };
  }

  if (remaining <= ROOT_CAPACITY_WARNING_THRESHOLD) {
    return {
      remainingRootSlots: remaining,
      rootCapacityUsedPercent: usedPercent,
      rootCapacitySeverity: "warning",
      rootCapacityWarning:
        `Root capacity is low: ${usedLabel}. This list governs private_claim ` +
        `and the non-ZK committee withdraw only — plan root rotation for those ` +
        `paths. withdraw_zk readiness does not consume these slots.`,
    };
  }

  return {
    remainingRootSlots: remaining,
    rootCapacityUsedPercent: usedPercent,
    rootCapacitySeverity: "ok",
  };
}

// ── Devnet-only guard ────────────────────────────────────────────────────────────

/**
 * Refuses to operate on any profile that is not clearly a devnet endpoint. This
 * is a status/readiness tool for the shared Cirrus devnet alpha pool only; it
 * must never be pointed at mainnet (and there is no real-funds path here).
 */
export function assertDevnetProfile(profile: CirrusDevnetAlphaProfile): void {
  const rpc = profile.rpc.toLowerCase();
  if (rpc.includes("mainnet")) {
    throw new Error(
      `refusing a non-devnet RPC (looks like mainnet): ${profile.rpc}`
    );
  }
  if (!rpc.includes("devnet")) {
    throw new Error(
      `refusing a non-devnet RPC (expected a devnet endpoint): ${profile.rpc}`
    );
  }
}

/**
 * Returns the profile to operate on. With an explicit --rpc-url override the
 * profile's RPC endpoint is replaced (all other public constants are kept); the
 * override is still subject to the devnet-only guard. Without an override the
 * canonical profile is returned unchanged. Pure and side-effect free.
 */
export function resolveProfile(
  profile: CirrusDevnetAlphaProfile,
  rpcUrl?: string
): CirrusDevnetAlphaProfile {
  return rpcUrl ? { ...profile, rpc: rpcUrl } : profile;
}

// ── Report builder (pure) ────────────────────────────────────────────────────────

/**
 * Merges the static profile with an optional on-chain verifier_config summary
 * into a single status report. Pure and side-effect free.
 *
 *   - offline: print the static profile only; no readiness is computed.
 *   - queryError: the chain read failed; report it without inventing readiness.
 *   - summary: the read-only verifier_config summary from runInspect.
 */
export function buildStatusReport(
  profile: CirrusDevnetAlphaProfile,
  opts: {
    /** S12: canonical-ring result for the expected root, when online. */
    canonical?: CanonicalRootCheck;
    offline: boolean;
    expectedRoot?: string;
    summary?: VerifierConfigSummary | null;
    queryError?: string;
  }
): SharedPoolStatus {
  const status: SharedPoolStatus = {
    profile: profile.name,
    rpc: profile.rpc,
    programId: profile.programId,
    poolPda: profile.poolPda,
    configPda: profile.configPda,
    noteTreePda: profile.noteTreePda,
    defaultDenomination: profile.defaultDenomination,
    defaultFee: profile.defaultFee,
    rootSubmission: "operator-managed",
    zkRootAuthority: "program-canonical-ring",
    offline: opts.offline,
  };

  if (opts.offline) {
    status.note =
      "offline: static profile only; the on-chain config was not queried.";
    // Echo the requested root (lowercased) but assert no presence/readiness:
    // nothing was read from the chain, so those verdicts stay undefined.
    if (opts.expectedRoot !== undefined) {
      status.expectedRoot = opts.expectedRoot.toLowerCase();
    }
    return status;
  }

  if (opts.queryError !== undefined) {
    status.note = `on-chain config query failed: ${opts.queryError}`;
    return status;
  }

  const summary = opts.summary;
  if (summary === undefined || summary === null) {
    status.note = "on-chain config unavailable.";
    return status;
  }

  status.configExists = summary.exists;
  if (!summary.exists) {
    status.note =
      "verifier_config account not found at the configured PDA — the shared pool is not ready.";
    if (opts.expectedRoot !== undefined) {
      status.expectedRoot = opts.expectedRoot.toLowerCase();
      status.expectedRootPresent = false;
      status.ready = false;
    }
    return status;
  }

  status.paused = summary.paused;
  status.allowedRootCount = summary.allowedRootCount;
  status.maxRoots = summary.maxRoots;

  if (
    summary.allowedRootCount !== undefined &&
    summary.maxRoots !== undefined
  ) {
    const capacity = evaluateRootCapacity({
      allowedRootCount: summary.allowedRootCount,
      maxRoots: summary.maxRoots,
    });
    status.remainingRootSlots = capacity.remainingRootSlots;
    status.rootCapacityUsedPercent = capacity.rootCapacityUsedPercent;
    status.rootCapacitySeverity = capacity.rootCapacitySeverity;
    if (capacity.rootCapacityWarning !== undefined) {
      status.rootCapacityWarning = capacity.rootCapacityWarning;
    }
  }

  if (opts.expectedRoot !== undefined) {
    status.expectedRoot =
      summary.expectedRoot ?? opts.expectedRoot.toLowerCase();
    // allowed_roots membership — scoped to private_claim and the non-ZK path.
    status.expectedRootPresent = summary.expectedRootPresent;

    // S12 (finding S12-F-04): withdraw_zk readiness comes from the CANONICAL
    // ring, never from allowed_roots. A valid canonical root must not be blocked
    // merely because it is absent from the obsolete admin allowlist, and an
    // allowlisted root must not be reported ready when the program never
    // computed it.
    if (opts.canonical !== undefined) {
      status.canonicalRootPresent = opts.canonical.present;
      status.canonicalLeafCount = opts.canonical.leafCount;
      if (opts.canonical.note !== undefined) {
        status.canonicalRootNote = opts.canonical.note;
      }
    }

    status.ready =
      summary.exists === true &&
      summary.paused === false &&
      status.canonicalRootPresent === true;

    if (status.ready !== true && status.canonicalRootPresent !== true) {
      status.note =
        status.canonicalRootNote ??
        "expected root is not canonical (not in note_tree_state.recent_roots)";
    }
  }

  return status;
}

// ── Runner ───────────────────────────────────────────────────────────────────────

/**
 * Produces the status report. In offline mode it never touches the network. In
 * online mode it performs a single read-only verifier_config read via runInspect
 * (which only calls deps.getAccountInfo — no wallet, no keypair, no transaction).
 */
// ── Canonical note-tree readiness (S12) ──────────────────────────────────────
//
// `withdraw_zk` accepts a root ONLY if it appears in the program-maintained
// 32-entry `recent_roots` ring in `NoteTreeState`. `config.allowed_roots` is not
// consulted by that path at all, so allowed-roots membership must never be used
// as a ZK-withdrawal readiness signal (finding S12-F-04).

/** NoteTreeState byte offsets — must match programs/.../state.rs. */
const NOTE_TREE_LEN = 1721;
const NOTE_TREE_LEAF_COUNT_OFF = 8;
const NOTE_TREE_RING_OFF = 664;
const NOTE_TREE_ROOT_WINDOW = 32;

export interface CanonicalRootCheck {
  /** The note tree decoded at the current 1721-byte layout. */
  decoded: boolean;
  /** Number of leaves admitted in this canonical epoch. */
  leafCount?: number;
  /** True when the expected root is in `recent_roots`. */
  present?: boolean;
  /** Why the check could not be made, when it could not. */
  note?: string;
}

/**
 * Decide whether `expectedRootHex` is CANONICAL — present in the program's
 * `recent_roots` ring.
 *
 * Pure: takes raw account bytes, performs no I/O. The zero root is never
 * canonical (unwritten ring slots are zero), and a tree with no deposits
 * authorizes nothing.
 */
export function canonicalRootPresent(
  data: Buffer,
  expectedRootHex: string
): CanonicalRootCheck {
  if (data.length !== NOTE_TREE_LEN) {
    return {
      decoded: false,
      note:
        `note tree is ${data.length} bytes, expected ${NOTE_TREE_LEN}; ` +
        "it may predate the S12 migration",
    };
  }
  const leafCount = Number(data.readBigUInt64LE(NOTE_TREE_LEAF_COUNT_OFF));
  const want = expectedRootHex.toLowerCase();
  if (/^0{64}$/.test(want)) {
    return {
      decoded: true,
      leafCount,
      present: false,
      note: "the zero root is never canonical",
    };
  }
  if (leafCount === 0) {
    return {
      decoded: true,
      leafCount,
      present: false,
      note: "the canonical epoch has no deposits yet; no root authorizes a withdrawal",
    };
  }
  let present = false;
  for (let i = 0; i < NOTE_TREE_ROOT_WINDOW; i++) {
    const off = NOTE_TREE_RING_OFF + i * 32;
    if (data.subarray(off, off + 32).toString("hex") === want) {
      present = true;
      break;
    }
  }
  return {
    decoded: true,
    leafCount,
    present,
    note: present
      ? undefined
      : "root is not in the 32-entry canonical ring; it may have been evicted by 32 later deposits",
  };
}

export async function runStatus(
  profile: CirrusDevnetAlphaProfile,
  args: StatusArgs,
  deps: InspectDeps
): Promise<SharedPoolStatus> {
  assertDevnetProfile(profile);

  if (args.offline) {
    return buildStatusReport(profile, {
      offline: true,
      expectedRoot: args.expectedRoot,
    });
  }

  try {
    const summary = await runInspect(
      {
        rpcUrl: profile.rpc,
        programId: profile.programId,
        configPda: profile.configPda,
        expectedRoot: args.expectedRoot,
        commitment: args.commitment,
        json: false,
      },
      deps
    );
    // S12: fetch the canonical note tree so readiness reflects the ring the
    // program actually consults, not the admin allowlist.
    let canonical: CanonicalRootCheck | undefined;
    if (args.expectedRoot !== undefined) {
      try {
        const info = await deps.getAccountInfo(
          new PublicKey(profile.noteTreePda),
          args.commitment ?? "confirmed"
        );
        canonical =
          info === null
            ? {
                decoded: false,
                note: "note_tree account not found; the canonical epoch is unavailable",
              }
            : canonicalRootPresent(info.data, args.expectedRoot);
      } catch (err) {
        canonical = {
          decoded: false,
          note: `canonical note-tree query failed: ${(err as Error).message}`,
        };
      }
    }

    return buildStatusReport(profile, {
      offline: false,
      expectedRoot: args.expectedRoot,
      summary,
      canonical,
    });
  } catch (err) {
    return buildStatusReport(profile, {
      offline: false,
      expectedRoot: args.expectedRoot,
      queryError: (err as Error).message,
    });
  }
}

// ── Output formatting ────────────────────────────────────────────────────────────

export function formatStatusHuman(s: SharedPoolStatus): string {
  const lines: string[] = [];
  const W = 20;
  const row = (k: string, v: string): void => {
    lines.push(`${k.padEnd(W)} ${v}`);
  };

  lines.push("Shared pool status — Cirrus devnet alpha");
  lines.push("");
  lines.push(`  ${BANNER}`);
  lines.push("  Read-only. No wallet, no keypairs, no transactions.");
  lines.push("");
  row("Profile:", s.profile);
  row("RPC:", s.rpc);
  row("Program ID:", s.programId);
  row("Pool PDA:", s.poolPda);
  row("Config PDA:", s.configPda);
  row("Note tree PDA:", s.noteTreePda);
  row(
    "Default denom:",
    `${s.defaultDenomination} lamports (1 SOL recommended alpha bucket)`
  );
  row("Default fee:", `${s.defaultFee} lamports`);
  row(
    "Root submission:",
    "operator-managed, and scoped to private_claim / non-ZK withdraw only"
  );
  row(
    "withdraw_zk root:",
    "program-canonical ring (note_tree_state.recent_roots) — allowed_roots is NOT read"
  );

  if (s.offline) {
    lines.push("");
    lines.push(
      "Offline: static profile only; the on-chain config was not queried."
    );
    return lines.join("\n");
  }

  lines.push("");

  // Config missing or query failed: report and stop.
  if (s.configExists !== true) {
    lines.push(s.note ?? "on-chain config unavailable.");
    if (s.expectedRoot !== undefined) {
      row("Expected root:", s.expectedRoot);
      row("Root in allowed_roots:", String(s.expectedRootPresent));
      row(
        "Root CANONICAL (recent_roots):",
        s.canonicalRootPresent === undefined
          ? "unknown"
          : String(s.canonicalRootPresent)
      );
      row("Ready (withdraw_zk):", String(s.ready));
    }
    return lines.join("\n");
  }

  row("Config exists:", String(s.configExists));
  if (s.paused !== undefined) row("Paused:", String(s.paused));
  if (s.allowedRootCount !== undefined && s.maxRoots !== undefined) {
    row("Allowed roots:", `${s.allowedRootCount}/${s.maxRoots}`);
  }
  if (s.remainingRootSlots !== undefined) {
    row(
      "Root slots left:",
      `${s.remainingRootSlots} (${s.rootCapacityUsedPercent}% used, ${s.rootCapacitySeverity})`
    );
  }
  if (s.rootCapacityWarning !== undefined) {
    lines.push("");
    lines.push(`  [${s.rootCapacitySeverity}] ${s.rootCapacityWarning}`);
  }

  if (s.expectedRoot !== undefined) {
    lines.push("");
    row("Expected root:", s.expectedRoot);
    row("Root in allowed_roots:", String(s.expectedRootPresent));
    row(
      "Root CANONICAL (recent_roots):",
      s.canonicalRootPresent === undefined
        ? "unknown"
        : String(s.canonicalRootPresent)
    );
    row("Ready to simulate:", String(s.ready));
    if (s.ready !== true) {
      lines.push("");
      lines.push(
        "Not ready: the expected root is not in the program-maintained canonical " +
          "recent_roots ring. There is no operator step — a root becomes canonical " +
          "when your own deposit confirms, and is evicted after 32 later deposits."
      );
      if (s.canonicalRootNote !== undefined) {
        lines.push(`  reason: ${s.canonicalRootNote}`);
      }
      lines.push(
        "  If it was evicted, re-export the witness against a current root and " +
          "regenerate the proof. Allow-listing cannot make a root canonical."
      );
    }
  } else {
    lines.push("");
    lines.push(
      "Pass --expected-root <64-hex> to check whether the root for your withdrawal " +
        "is CANONICAL — present in note_tree_state.recent_roots, which is what " +
        "withdraw_zk actually requires. allowed_roots is reported alongside it but " +
        "governs private_claim and the non-ZK withdraw path only."
    );
  }

  return lines.join("\n");
}

export function formatStatusJson(s: SharedPoolStatus): string {
  return JSON.stringify(s, null, 2);
}

// ── Help ───────────────────────────────────────────────────────────────────────

export function statusHelp(): string {
  const p = CIRRUS_DEVNET_ALPHA_PROFILE;
  return [
    "shared_pool_status_devnet.ts — read-only shared-pool status / readiness",
    "",
    `  ${BANNER}`,
    "",
    "  Prints the shared Cirrus devnet alpha pool profile and, unless --offline,",
    "  reads the on-chain verifier_config and note_tree_state (read-only) to report",
    "  whether a given root is CANONICAL — present in the program-maintained",
    "  recent_roots ring, which is what withdraw_zk requires.",
    "",
    "  Strictly read-only: needs no wallet and no keypairs, sends no transactions,",
    "  and never submits roots.",
    "",
    "  allowed_roots membership is reported alongside, but since S12 it does NOT",
    "  gate withdraw_zk: it governs private_claim and the non-ZK withdraw path.",
    "  Root submission remains operator-managed for those paths only, and is not",
    "  part of withdraw_zk readiness.",
    "",
    "Usage:",
    "  npx ts-node scripts/ops/shared_pool_status_devnet.ts [options]",
    "",
    "Options:",
    "  --rpc-url <url>            Override the devnet RPC endpoint (default: profile RPC).",
    "  --expected-root <64-hex>   Check whether this root is CANONICAL (withdraw_zk readiness).",
    "  --commitment <level>       processed | confirmed | finalized (default confirmed).",
    "  --offline                  Print the static profile only; do not query the chain.",
    "  --json                     Emit JSON instead of human-readable text.",
    "  --help                     Show this help and exit.",
    "",
    `Profile (public devnet constants): ${p.name} @ ${p.rpc}`,
  ].join("\n");
}

// ── Argument parsing ─────────────────────────────────────────────────────────────

const VALUED_FLAGS = new Set(["--rpc-url", "--expected-root", "--commitment"]);
const BOOL_FLAGS = new Set(["--offline", "--json"]);

export function parseArgs(argv: string[]): StatusArgs {
  let expectedRoot: string | undefined;
  let commitment: "processed" | "confirmed" | "finalized" = "confirmed";
  let offline = false;
  let json = false;
  let rpcUrl: string | undefined;

  let i = 0;
  while (i < argv.length) {
    const flag = argv[i];
    if (VALUED_FLAGS.has(flag)) {
      const next = argv[i + 1];
      if (
        next === undefined ||
        VALUED_FLAGS.has(next) ||
        BOOL_FLAGS.has(next)
      ) {
        throw new Error(
          `parseArgs: ${flag} requires a value but none was provided`
        );
      }
      switch (flag) {
        case "--rpc-url":
          rpcUrl = next;
          break;
        case "--expected-root":
          validateRootHex(next, "--expected-root");
          expectedRoot = next.toLowerCase();
          break;
        case "--commitment":
          if (
            next !== "processed" &&
            next !== "confirmed" &&
            next !== "finalized"
          ) {
            throw new Error(
              `parseArgs: --commitment must be processed, confirmed, or finalized; got: ${next}`
            );
          }
          commitment = next;
          break;
      }
      i += 2;
    } else if (BOOL_FLAGS.has(flag)) {
      if (flag === "--offline") offline = true;
      if (flag === "--json") json = true;
      i++;
    } else {
      throw new Error(`parseArgs: unknown flag: ${flag}`);
    }
  }

  return { expectedRoot, commitment, offline, json, rpcUrl };
}

// ── CLI entry point ──────────────────────────────────────────────────────────────

if (require.main === module) {
  (async () => {
    const argv = process.argv.slice(2);

    if (argv.includes("--help") || argv.includes("-h")) {
      console.log(statusHelp());
      process.exit(0);
    }

    let args: StatusArgs;
    try {
      args = parseArgs(argv);
    } catch (err) {
      console.error((err as Error).message);
      process.exit(1);
    }

    // An optional --rpc-url override replaces only the endpoint; the resolved
    // profile is still subject to the devnet-only guard below.
    const profile = resolveProfile(CIRRUS_DEVNET_ALPHA_PROFILE, args.rpcUrl);

    try {
      assertDevnetProfile(profile);
    } catch (err) {
      console.error((err as Error).message);
      process.exit(1);
    }

    // Offline path: never opens a connection.
    if (args.offline) {
      const status = buildStatusReport(profile, {
        offline: true,
        expectedRoot: args.expectedRoot,
      });
      console.log(
        args.json ? formatStatusJson(status) : formatStatusHuman(status)
      );
      process.exit(0);
    }

    // Online path: a single read-only RPC connection; getAccountInfo only.
    const connection = new Connection(profile.rpc, args.commitment);
    const deps: InspectDeps = {
      getAccountInfo: async (pda, commitment) => {
        const info = await connection.getAccountInfo(
          pda,
          commitment as Commitment
        );
        if (info === null) return null;
        return { data: info.data as Buffer, owner: info.owner };
      },
    };

    const status = await runStatus(profile, args, deps);
    console.log(
      args.json ? formatStatusJson(status) : formatStatusHuman(status)
    );

    if (status.configExists !== true) {
      process.exit(1); // config missing or query failed
    }
    if (status.expectedRoot !== undefined && status.ready !== true) {
      process.exit(1); // expected root not present / not ready
    }
    process.exit(0);
  })();
}
