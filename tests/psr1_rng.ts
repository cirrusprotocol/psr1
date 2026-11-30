// PSR-1 Lite V1 — B10 production RNG seam: §34.9 RN-1 … RN-22 (plan entry F-18).
//
// THE SUBJECT IS `lib/psr1/rng.ts` AND NOTHING ELSE. Every deterministic case drives the
// frozen sampler through the named test-only seam (RNG-21 / RNG-21a): a byte-source
// double of the `(size) => Buffer` shape feeds RNG-09 STEP 1 ONLY, and steps 2-7, both
// bounds and the fresh-E comparison run unchanged. No production entry is patched, no
// provider is replaced and no module singleton is rebound.
//
// WHERE MASKING CHANGES THE SUPPLIED BYTES, THE EXPECTATION IS STATED AGAINST THE MASKED
// VALUE, never the raw bytes (§34.9 preamble).
//
// WHAT THIS SUITE DOES NOT DO. It makes no statistical claim about the production
// source: no distribution test, no entropy estimate, no repeated-sampling comparison.
// The production path is asserted by what it is wired to and by the domain of what it
// returns, not by how random its output looks.
//
// TRIPWIRES, NOT REPLACEMENTS. RN-5 requires instrumenting "the module's imports and the
// global". The globals named by RNG-03 are wrapped in counting pass-throughs for the
// duration of one synchronous failure path and restored in `finally`; they are never
// used to supply a value to the sampler.

import { expect } from "chai";
import * as fs from "fs";
import * as path from "path";
import * as ts from "typescript";

import {
  MAX_E_SAMPLING_DRAWS,
  MAX_FRESH_E_RESAMPLES,
  PSR1_E_CANDIDATE_BITS,
  PSR1_E_CANDIDATE_BYTES,
  PSR1_E_CANDIDATE_MSB_MASK,
  Psr1RandomByteSource,
  Psr1RngError,
  Psr1RngErrorCode,
  __psr1TestOnlyDrawCandidate,
  __psr1TestOnlyProductionByteSource,
  __psr1TestOnlySampleEphemeralScalar,
  __psr1TestOnlySampleFreshEphemeral,
  samplePsr1V1EphemeralScalar,
  samplePsr1V1FreshEphemeral,
} from "../lib/psr1/rng";
import * as RNG from "../lib/psr1/rng";
import {
  PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER,
  initPsr1Delivery,
  psr1V1DeliveryEphemeralPublic,
} from "../lib/psr1/delivery";

const REPO_ROOT = path.resolve(__dirname, "..");
const RNG_MODULE = path.join(REPO_ROOT, "lib", "psr1", "rng.ts");

// ── Frozen literals, stated HERE and imported from no producer ────────────────
//
// A comparison whose two sides both come from the module under test proves only
// self-consistency. These are transcribed from the sealed contract (§15.4, §34.9) and
// the independent HIGH-05 recheck's §13 boundary table.

/** The Baby Jubjub prime-order subgroup order `l`. */
const PINNED_L =
  2736030358979909402780800718157159386076813972158567259200215660948447373041n;
/** `l`, `l - 1` and `l + 1` as 32 big-endian bytes (HIGH-05 recheck §13). */
const PINNED_L_BE_HEX =
  "060c89ce5c263405370a08b6d0302b0bab3eedb83920ee0a677297dc392126f1";
const PINNED_L_MINUS_1_BE_HEX =
  "060c89ce5c263405370a08b6d0302b0bab3eedb83920ee0a677297dc392126f0";
const PINNED_L_PLUS_1_BE_HEX =
  "060c89ce5c263405370a08b6d0302b0bab3eedb83920ee0a677297dc392126f2";
const PINNED_CANDIDATE_BITS = 251;
const PINNED_MSB_MASK = 0x07;
const PINNED_MAX_E_SAMPLING_DRAWS = 64;
const PINNED_MAX_FRESH_E_RESAMPLES = 8;
const TWO_251 = 1n << 251n;
const TWO_248 = 1n << 248n;

// ── The byte-source double (RNG-21a (a)-(h)) ──────────────────────────────────

/** One scripted provider response. */
type Response =
  | { readonly bytes: Buffer }
  | { readonly throws: unknown }
  | { readonly raw: unknown }
  | { readonly view: Uint8Array };

interface ScriptedSource {
  readonly source: Psr1RandomByteSource;
  /** RNG-21a (e): how many draws the sampler requested. */
  calls(): number;
  /** Every mutable byte container actually handed to the sampler, in order. */
  readonly handed: Uint8Array[];
  /** Every `size` argument the sampler requested. */
  readonly sizes: number[];
}

/**
 * A scripted double. Each response is COPIED at hand-over, so the sampler's per-draw
 * overwrite (RNG-23a) is observable on the handed object without disturbing the script.
 * A request beyond the script throws a distinct marker, which the sampler would surface
 * as a provider failure — every bounded case below asserts the exact call count, so such
 * a request is a test failure rather than a silent pass.
 */
function scripted(responses: readonly Response[]): ScriptedSource {
  let n = 0;
  const handed: Uint8Array[] = [];
  const sizes: number[] = [];
  const source = ((size: number): Buffer => {
    sizes.push(size);
    const r = responses[n];
    n += 1;
    if (r === undefined) throw new Error("scripted double: draw beyond script");
    if ("throws" in r) throw r.throws;
    if ("raw" in r) return r.raw as Buffer;
    if ("view" in r) {
      const copy = new Uint8Array(r.view);
      handed.push(copy);
      return copy as unknown as Buffer;
    }
    const copy = Buffer.from(r.bytes);
    handed.push(copy);
    return copy;
  }) as Psr1RandomByteSource;
  return { source, calls: () => n, handed, sizes };
}

function be32(x: bigint): Buffer {
  if (x < 0n || x >= 1n << 256n) throw new Error("be32: out of range");
  return Buffer.from(x.toString(16).padStart(64, "0"), "hex");
}

function bytes(hex: string): { readonly bytes: Buffer } {
  return { bytes: Buffer.from(hex, "hex") };
}

function value(x: bigint): { readonly bytes: Buffer } {
  return { bytes: be32(x) };
}

function repeat<T>(item: T, count: number): T[] {
  return new Array(count).fill(item);
}

/** An in-domain scalar with no special structure, used as "the valid draw". */
const VALID_A =
  0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcden;
const VALID_B =
  0x0456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef01n;
/** An out-of-domain response: exactly `l`, unchanged by the mask. */
const REJECT = value(PINNED_L);

function refusalOf(fn: () => unknown): Psr1RngError {
  try {
    fn();
  } catch (e: unknown) {
    if (e instanceof Psr1RngError) return e;
    throw new Error(
      `expected a typed Psr1RngError, got: ${
        e instanceof Error ? `${e.name}: ${e.message}` : String(e)
      }`
    );
  }
  throw new Error("expected a typed Psr1RngError, but the call returned");
}

function expectCode(e: Psr1RngError, code: Psr1RngErrorCode): void {
  expect(e.code, e.message).to.equal(code);
  expect(e.name).to.equal("Psr1RngError");
  expect(e.message.startsWith(`${code}: `)).to.equal(true);
}

function allZero(buf: Uint8Array): boolean {
  for (let i = 0; i < buf.length; i += 1) if (buf[i] !== 0) return false;
  return true;
}

/** Every text surface an error exposes: message, stack, string form and own fields. */
function diagnosticSurface(e: unknown): string {
  if (!(e instanceof Error)) return String(e);
  const parts = [e.message, String(e.stack), String(e)];
  for (const key of Object.getOwnPropertyNames(e))
    parts.push(
      `${key}=${String((e as unknown as Record<string, unknown>)[key])}`
    );
  try {
    parts.push(JSON.stringify(e));
  } catch {
    parts.push("<unserializable>");
  }
  return parts.join("\n");
}

/** The textual forms under which a secret-equivalent value could leak. */
function secretForms(x: bigint): string[] {
  return [x.toString(10), x.toString(16), x.toString(16).padStart(64, "0")];
}

/** Capture `console.*` while `fn` runs. The module under test must write nothing. */
function withConsoleCapture<T>(fn: () => T): { result: T; lines: string[] } {
  const lines: string[] = [];
  const methods = ["log", "info", "warn", "error", "debug", "trace"] as const;
  const saved = methods.map((m) => console[m]);
  methods.forEach((m) => {
    (console as unknown as Record<string, unknown>)[m] = (
      ...args: unknown[]
    ) => {
      lines.push(args.map((a) => String(a)).join(" "));
    };
  });
  try {
    return { result: fn(), lines };
  } finally {
    methods.forEach((m, i) => {
      (console as unknown as Record<string, unknown>)[m] = saved[i];
    });
  }
}

// ── Static view of the seam (RN-1, RN-5, RN-14, RN-19, RN-21, RN-22) ──────────

const RNG_SOURCE = fs.readFileSync(RNG_MODULE, "utf8");
const RNG_AST = ts.createSourceFile(
  RNG_MODULE,
  RNG_SOURCE,
  ts.ScriptTarget.ES2020,
  true,
  ts.ScriptKind.TS
);

interface ImportFact {
  readonly from: string;
  readonly names: readonly string[];
}

function importsOf(sf: ts.SourceFile): ImportFact[] {
  const out: ImportFact[] = [];
  sf.statements.forEach((st) => {
    if (!ts.isImportDeclaration(st)) return;
    const from = (st.moduleSpecifier as ts.StringLiteral).text;
    const names: string[] = [];
    const clause = st.importClause;
    if (clause?.name) names.push(clause.name.text);
    const nb = clause?.namedBindings;
    if (nb && ts.isNamedImports(nb))
      nb.elements.forEach((el) => names.push(el.name.text));
    if (nb && ts.isNamespaceImport(nb)) names.push(`* as ${nb.name.text}`);
    out.push({ from, names });
  });
  return out;
}

function functionNamed(
  sf: ts.SourceFile,
  name: string
): ts.FunctionDeclaration {
  const found = sf.statements.find(
    (st): st is ts.FunctionDeclaration =>
      ts.isFunctionDeclaration(st) && st.name?.text === name
  );
  if (found === undefined) throw new Error(`${name} is not declared`);
  return found;
}

function identifiersIn(node: ts.Node): string[] {
  const out: string[] = [];
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n)) out.push(n.text);
    ts.forEachChild(n, visit);
  };
  visit(node);
  return out;
}

function nodesOf(sf: ts.SourceFile, pred: (n: ts.Node) => boolean): ts.Node[] {
  const out: ts.Node[] = [];
  const visit = (n: ts.Node): void => {
    if (pred(n)) out.push(n);
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return out;
}

/** Source text with comments removed, so prose cannot satisfy or trip a scan. */
function codeOnly(sf: ts.SourceFile): string {
  const printer = ts.createPrinter({ removeComments: true });
  return printer.printFile(sf);
}

const RNG_CODE = codeOnly(RNG_AST);

/** RNG-03's forbidden sources and every other randomness API name (RNG-02). */
const WEAK_OR_OTHER_RANDOMNESS = [
  /\bMath\.random\b/,
  /\bDate\.now\b/,
  /\bhrtime\b/,
  /\bperformance\.now\b/,
  /\brandomInt\b/,
  /\brandomFill(Sync)?\b/,
  /\brandomUUID\b/,
  /\bgetRandomValues\b/,
  /\bwebcrypto\b/,
];

// ─────────────────────────────────────────────────────────────────────────────

describe("PSR-1 Lite V1 — B10 production RNG seam (F-18, §34.9)", function () {
  this.timeout(600000);

  before(async function () {
    // The fresh-E path derives `E` through the frozen delivery producer.
    await initPsr1Delivery();
  });

  describe("frozen constants and the imported domain", () => {
    it("the four frozen constants hold their contract values", () => {
      expect(PSR1_E_CANDIDATE_BITS).to.equal(PINNED_CANDIDATE_BITS);
      expect(PSR1_E_CANDIDATE_BYTES).to.equal(32);
      expect(PSR1_E_CANDIDATE_MSB_MASK).to.equal(PINNED_MSB_MASK);
      expect(MAX_E_SAMPLING_DRAWS).to.equal(PINNED_MAX_E_SAMPLING_DRAWS);
      expect(MAX_FRESH_E_RESAMPLES).to.equal(PINNED_MAX_FRESH_E_RESAMPLES);
    });

    it("the pinned boundary encodings are the big-endian bytes of the imported l", () => {
      expect(PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER).to.equal(PINNED_L);
      expect(be32(PINNED_L).toString("hex")).to.equal(PINNED_L_BE_HEX);
      expect(be32(PINNED_L - 1n).toString("hex")).to.equal(
        PINNED_L_MINUS_1_BE_HEX
      );
      expect(be32(PINNED_L + 1n).toString("hex")).to.equal(
        PINNED_L_PLUS_1_BE_HEX
      );
      // All three leading bytes are 0x06, which the 0x07 mask leaves unchanged, so
      // RN-8 … RN-10 exercise the intended post-mask values rather than altered inputs.
      for (const hex of [
        PINNED_L_BE_HEX,
        PINNED_L_MINUS_1_BE_HEX,
        PINNED_L_PLUS_1_BE_HEX,
      ]) {
        const msb = Buffer.from(hex, "hex")[0];
        expect(msb).to.equal(0x06);
        expect(msb & PINNED_MSB_MASK).to.equal(msb);
      }
    });
  });

  describe("provider (RN-1 … RN-5)", () => {
    it("RN-1 — the production default is the Node CSPRNG and nothing else", () => {
      // Wiring, asserted on the module's own syntax tree rather than on prose.
      const imports = importsOf(RNG_AST);
      const crypto = imports.filter((i) => i.from === "crypto");
      expect(crypto, "exactly one node:crypto import").to.have.length(1);
      expect(crypto[0].names).to.deep.equal(["randomBytes"]);

      const provider = functionNamed(RNG_AST, "productionByteSource");
      const providerIds = identifiersIn(provider);
      expect(providerIds).to.include("randomBytes");
      const entry = functionNamed(RNG_AST, "samplePsr1V1EphemeralScalar");
      expect(identifiersIn(entry)).to.include("productionByteSource");
      const fresh = functionNamed(RNG_AST, "samplePsr1V1FreshEphemeral");
      expect(identifiersIn(fresh)).to.include("productionByteSource");

      // No other randomness API is reachable from the seam.
      for (const re of WEAK_OR_OTHER_RANDOMNESS)
        expect(re.test(RNG_CODE), `rng.ts names ${re.source}`).to.equal(false);

      // The exported production source is that function, and it yields 32 bytes.
      const production = __psr1TestOnlyProductionByteSource();
      expect(production).to.be.a("function");
      const drawn = production(PSR1_E_CANDIDATE_BYTES);
      expect(Buffer.isBuffer(drawn)).to.equal(true);
      expect(drawn.length).to.equal(32);

      // And the production entry returns an admitted scalar.
      const e = samplePsr1V1EphemeralScalar();
      expect(typeof e).to.equal("bigint");
      expect(e >= 1n && e <= PINNED_L - 1n).to.equal(true);
    });

    it("RN-2 — a throwing provider fails closed immediately, with no further draw", () => {
      for (const at of [1, 2, 5]) {
        const s = scripted([
          ...repeat(REJECT, at - 1),
          { throws: new Error("provider exploded") },
          value(VALID_A),
        ]);
        const err = refusalOf(() =>
          __psr1TestOnlySampleEphemeralScalar(s.source)
        );
        expectCode(err, "PSR1_RNG_PROVIDER_FAILURE");
        expect(s.calls(), `throw at draw ${at}`).to.equal(at);
      }
    });

    it("RN-3 — an unavailable provider is a typed PROVIDER_UNAVAILABLE refusal", () => {
      for (const bad of [undefined, null, 32, "randomBytes", {}]) {
        const err = refusalOf(() =>
          __psr1TestOnlySampleEphemeralScalar(bad as never)
        );
        expectCode(err, "PSR1_RNG_PROVIDER_UNAVAILABLE");
        const fresh = refusalOf(() =>
          __psr1TestOnlySampleFreshEphemeral(bad as never, 1n)
        );
        expectCode(fresh, "PSR1_RNG_PROVIDER_UNAVAILABLE");
      }
      // A provider that reports its own unavailability keeps that class; it is not
      // relabelled as a generic failure.
      const s = scripted([
        {
          throws: new Psr1RngError(
            "PSR1_RNG_PROVIDER_UNAVAILABLE",
            "no OS entropy in this runtime"
          ),
        },
      ]);
      expectCode(
        refusalOf(() => __psr1TestOnlySampleEphemeralScalar(s.source)),
        "PSR1_RNG_PROVIDER_UNAVAILABLE"
      );
      expect(s.calls()).to.equal(1);
      // The production source itself refuses with this class when the CSPRNG is absent.
      const provider = functionNamed(RNG_AST, "productionByteSource");
      expect(provider.getText()).to.include("PSR1_RNG_PROVIDER_UNAVAILABLE");
    });

    it("RN-4 — unusable data fails closed; a short or long read is never topped up", () => {
      const malformed: { what: string; r: Response }[] = [
        { what: "short (31)", r: { bytes: Buffer.alloc(31, 0x11) } },
        { what: "long (33)", r: { bytes: Buffer.alloc(33, 0x11) } },
        { what: "empty", r: { bytes: Buffer.alloc(0) } },
        { what: "short view", r: { view: new Uint8Array(16).fill(0x22) } },
        { what: "string", r: { raw: "0".repeat(64) } },
        { what: "number array", r: { raw: new Array(32).fill(1) } },
        { what: "null", r: { raw: null } },
        { what: "undefined", r: { raw: undefined } },
        { what: "bigint", r: { raw: VALID_A } },
      ];
      for (const { what, r } of malformed) {
        // A valid response follows, so a silent top-up or retry would SUCCEED.
        const s = scripted([r, value(VALID_A)]);
        const err = refusalOf(() =>
          __psr1TestOnlySampleEphemeralScalar(s.source)
        );
        expectCode(err, "PSR1_RNG_PROVIDER_FAILURE");
        expect(s.calls(), what).to.equal(1);
        expect(s.sizes, what).to.deep.equal([32]);
      }
      // A correctly sized all-zero response is an ordinary draw that decodes to 0 and
      // is REJECTED by RNG-11 (HIGH-05 recheck NOTE-01). A provider stuck on it
      // exhausts the bound: a typed failure, never a returned zero.
      const zeros = scripted(repeat({ bytes: Buffer.alloc(32) }, 64));
      expectCode(
        refusalOf(() => __psr1TestOnlySampleEphemeralScalar(zeros.source)),
        "PSR1_RNG_DEFENSIVE_EXHAUSTION"
      );
      expect(zeros.calls()).to.equal(64);
    });

    it("RN-5 — no weak fallback: the global weak sources are never reached", () => {
      const imports = importsOf(RNG_AST);
      expect(imports.map((i) => i.from).sort()).to.deep.equal([
        "./delivery",
        "crypto",
      ]);
      expect(
        imports
          .find((i) => i.from === "./delivery")
          ?.names.slice()
          .sort()
      ).to.deep.equal([
        "PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER",
        "psr1V1DeliveryEphemeralPublic",
      ]);

      const counts: Record<string, number> = {};
      const g = globalThis as unknown as Record<string, unknown>;
      const perf = g.performance as { now: () => number } | undefined;
      const savedRandom = Math.random;
      const savedNow = Date.now;
      const savedHrtime = process.hrtime;
      const savedPerfNow = perf?.now;
      const trip = <F extends (...a: never[]) => unknown>(
        name: string,
        f: F
      ): F =>
        ((...a: never[]) => {
          counts[name] = (counts[name] ?? 0) + 1;
          return f(...a);
        }) as F;
      Math.random = trip("Math.random", savedRandom);
      Date.now = trip("Date.now", savedNow);
      const hr = trip("process.hrtime", savedHrtime) as typeof process.hrtime;
      hr.bigint = trip("process.hrtime.bigint", savedHrtime.bigint);
      process.hrtime = hr;
      if (perf && savedPerfNow)
        perf.now = trip("performance.now", savedPerfNow.bind(perf));
      try {
        const paths: (() => unknown)[] = [
          () =>
            __psr1TestOnlySampleEphemeralScalar(
              scripted([{ throws: new Error("x") }]).source
            ),
          () =>
            __psr1TestOnlySampleEphemeralScalar(
              scripted([{ bytes: Buffer.alloc(7) }]).source
            ),
          () =>
            __psr1TestOnlySampleEphemeralScalar(
              scripted(repeat(REJECT, 64)).source
            ),
          () =>
            __psr1TestOnlySampleFreshEphemeral(
              scripted(repeat(value(5n), 8)).source,
              psr1V1DeliveryEphemeralPublic(5n).value
            ),
        ];
        for (const p of paths) expect(() => p()).to.throw(Psr1RngError);
      } finally {
        Math.random = savedRandom;
        Date.now = savedNow;
        process.hrtime = savedHrtime;
        if (perf && savedPerfNow) perf.now = savedPerfNow;
      }
      expect(counts).to.deep.equal({});
    });
  });

  describe("the frozen candidate procedure (RN-6 … RN-14)", () => {
    it("RN-6 — a valid first draw returns that scalar and consumes exactly one draw", () => {
      const s = scripted([value(VALID_A), value(VALID_B)]);
      expect(__psr1TestOnlySampleEphemeralScalar(s.source)).to.equal(VALID_A);
      expect(s.calls()).to.equal(1);
      expect(s.sizes).to.deep.equal([32]);
    });

    it("RN-7 — a candidate decoding to 0 is rejected and redrawn, never returned", () => {
      // Raw all-zero, and a raw non-zero whose MASKED value is 0 (0xF8 & 0x07 == 0).
      for (const zero of [
        Buffer.alloc(32),
        Buffer.concat([Buffer.from([0xf8]), Buffer.alloc(31)]),
      ]) {
        expect(__psr1TestOnlyDrawCandidate(scripted([{ bytes: zero }]).source))
          .to.be.null;
        const s = scripted([{ bytes: zero }, value(VALID_A)]);
        expect(__psr1TestOnlySampleEphemeralScalar(s.source)).to.equal(VALID_A);
        expect(s.calls()).to.equal(2);
      }
    });

    it("RN-8 — exactly l is rejected at step 6 and redrawn", () => {
      expect(
        __psr1TestOnlyDrawCandidate(scripted([bytes(PINNED_L_BE_HEX)]).source)
      ).to.be.null;
      const s = scripted([bytes(PINNED_L_BE_HEX), value(VALID_A)]);
      expect(__psr1TestOnlySampleEphemeralScalar(s.source)).to.equal(VALID_A);
      expect(s.calls()).to.equal(2);
    });

    it("RN-9 — l + 1 is representable in 251 bits, unmasked, and rejected", () => {
      expect(PINNED_L + 1n < TWO_251).to.equal(true);
      expect(
        __psr1TestOnlyDrawCandidate(
          scripted([bytes(PINNED_L_PLUS_1_BE_HEX)]).source
        )
      ).to.be.null;
      const s = scripted([bytes(PINNED_L_PLUS_1_BE_HEX), value(VALID_B)]);
      expect(__psr1TestOnlySampleEphemeralScalar(s.source)).to.equal(VALID_B);
      expect(s.calls()).to.equal(2);
    });

    it("RN-10 — l - 1 is accepted and returned exactly, on draw 1", () => {
      const s = scripted([bytes(PINNED_L_MINUS_1_BE_HEX), value(VALID_A)]);
      expect(__psr1TestOnlySampleEphemeralScalar(s.source)).to.equal(
        PINNED_L - 1n
      );
      expect(s.calls()).to.equal(1);
    });

    it("RN-11 — 1 is accepted; the maximum candidate 2^251 - 1 is rejected", () => {
      const one = scripted([value(1n)]);
      expect(__psr1TestOnlySampleEphemeralScalar(one.source)).to.equal(1n);
      expect(one.calls()).to.equal(1);

      const max = Buffer.concat([Buffer.from([0x07]), Buffer.alloc(31, 0xff)]);
      expect(BigInt("0x" + max.toString("hex"))).to.equal(TWO_251 - 1n);
      expect(TWO_251 - 1n >= PINNED_L).to.equal(true);
      expect(__psr1TestOnlyDrawCandidate(scripted([{ bytes: max }]).source)).to
        .be.null;
    });

    it("RN-12 — the candidate is masked to exactly 251 bits before any domain test", () => {
      // 32 x 0xFF masks to 2^251 - 1 (>= l, rejected). 2^256 - 1 would ALSO be
      // rejected, so this vector alone cannot tell the two readings apart; the next
      // two vectors can, because each is ACCEPTED only if the mask was applied.
      const ff = Buffer.alloc(32, 0xff);
      const maskedFf = Buffer.from(ff);
      maskedFf[0] &= PINNED_MSB_MASK;
      expect(BigInt("0x" + maskedFf.toString("hex"))).to.equal(TWO_251 - 1n);
      expect(__psr1TestOnlyDrawCandidate(scripted([{ bytes: ff }]).source)).to
        .be.null;

      // 0xF9 & 0x07 == 0x01: the masked value is exactly 2^248 + 1, returned unchanged.
      const f9 = Buffer.concat([
        Buffer.from([0xf9]),
        Buffer.alloc(30),
        Buffer.from([0x01]),
      ]);
      expect(
        __psr1TestOnlyDrawCandidate(scripted([{ bytes: f9 }]).source)
      ).to.equal(TWO_248 + 1n);
      const s = scripted([{ bytes: f9 }]);
      expect(__psr1TestOnlySampleEphemeralScalar(s.source)).to.equal(
        TWO_248 + 1n
      );
      expect(s.calls()).to.equal(1);

      // 0xFE & 0x07 == 0x06: exactly five high bits cleared, 6 * 2^248 < l returned.
      const fe = Buffer.concat([Buffer.from([0xfe]), Buffer.alloc(31)]);
      expect(6n * TWO_248 < PINNED_L).to.equal(true);
      expect(
        __psr1TestOnlyDrawCandidate(scripted([{ bytes: fe }]).source)
      ).to.equal(6n * TWO_248);
    });

    it("RN-13 — the bytes are read BIG-ENDIAN, discriminatingly", () => {
      const lsbOne = Buffer.concat([Buffer.alloc(31), Buffer.from([0x01])]);
      const got = __psr1TestOnlySampleEphemeralScalar(
        scripted([{ bytes: lsbOne }]).source
      );
      expect(got).to.equal(1n);
      expect(got).to.not.equal(TWO_248); // the little-endian reading
      const msbOne = Buffer.concat([Buffer.from([0x01]), Buffer.alloc(31)]);
      const gotMsb = __psr1TestOnlySampleEphemeralScalar(
        scripted([{ bytes: msbOne }]).source
      );
      expect(gotMsb).to.equal(TWO_248);
      expect(gotMsb).to.not.equal(1n); // the little-endian reading
    });

    it("RN-14 — no modular reduction: a draw in [l, 2^251) is redrawn, never folded", () => {
      for (const residue of [1n, 5n, VALID_A % PINNED_L]) {
        const x = PINNED_L + residue;
        expect(x < TWO_251).to.equal(true);
        expect(__psr1TestOnlyDrawCandidate(scripted([value(x)]).source)).to.be
          .null;
        const s = scripted([value(x), value(VALID_B)]);
        const got = __psr1TestOnlySampleEphemeralScalar(s.source);
        expect(got).to.equal(VALID_B);
        expect(got).to.not.equal(x % PINNED_L);
        expect(s.calls()).to.equal(2);
      }
      // No `%` and no reduction helper anywhere in the seam's code.
      const percent = nodesOf(
        RNG_AST,
        (n) =>
          ts.isBinaryExpression(n) &&
          (n.operatorToken.kind === ts.SyntaxKind.PercentToken ||
            n.operatorToken.kind === ts.SyntaxKind.PercentEqualsToken)
      );
      expect(percent, "a % operator in rng.ts").to.have.length(0);
      expect(
        /\b(barrett|montgomery|modReduce|reduce)\b/i.test(RNG_CODE)
      ).to.equal(false);
    });
  });

  describe("the exact bounds (RN-15 … RN-18)", () => {
    it("RN-15 — 63 rejections then a valid draw 64 SUCCEEDS", () => {
      const s = scripted([...repeat(REJECT, 63), value(VALID_A)]);
      expect(__psr1TestOnlySampleEphemeralScalar(s.source)).to.equal(VALID_A);
      expect(s.calls()).to.equal(64);
    });

    it("RN-16 — 64 rejections raise exactly PSR1_RNG_DEFENSIVE_EXHAUSTION", () => {
      const s = scripted([...repeat(REJECT, 64), value(VALID_A)]);
      let returned: bigint | undefined;
      const err = refusalOf(() => {
        returned = __psr1TestOnlySampleEphemeralScalar(s.source);
      });
      expectCode(err, "PSR1_RNG_DEFENSIVE_EXHAUSTION");
      expect(returned).to.equal(undefined);
    });

    it("RN-17 — draw 65 is NEVER requested: the counter equals 64 exactly", () => {
      // Response 65 is valid: a 65th request would turn the refusal into a success.
      const s = scripted([...repeat(REJECT, 64), value(VALID_A)]);
      expect(() => __psr1TestOnlySampleEphemeralScalar(s.source)).to.throw(
        Psr1RngError
      );
      expect(s.calls()).to.equal(PINNED_MAX_E_SAMPLING_DRAWS);
      // Mixed rejection causes count identically.
      const mixed = scripted([
        ...repeat({ bytes: Buffer.alloc(32) }, 20),
        ...repeat(REJECT, 20),
        ...repeat({ bytes: Buffer.alloc(32, 0xff) }, 24),
        value(VALID_A),
      ]);
      expectCode(
        refusalOf(() => __psr1TestOnlySampleEphemeralScalar(mixed.source)),
        "PSR1_RNG_DEFENSIVE_EXHAUSTION"
      );
      expect(mixed.calls()).to.equal(64);
    });

    it("RN-18 — the fresh-E resample bound is exact: 8 attempts, never a 9th", () => {
      const collidedScalar = 123456789n;
      const collidedE = psr1V1DeliveryEphemeralPublic(collidedScalar).value;
      const collided = value(collidedScalar);

      // 7 collided attempts, then a distinct scalar: success on attempt 8.
      const ok = scripted([...repeat(collided, 7), value(VALID_A)]);
      const fresh = __psr1TestOnlySampleFreshEphemeral(ok.source, collidedE);
      expect(fresh.e).to.equal(VALID_A);
      expect(fresh.ephemeralPublic).to.equal(
        psr1V1DeliveryEphemeralPublic(VALID_A).value
      );
      expect(fresh.ephemeralPublic).to.not.equal(collidedE);
      expect(ok.calls()).to.equal(8);

      // 8 collided attempts: exhaustion, and attempt 9 (valid) is never drawn.
      const bad = scripted([...repeat(collided, 8), value(VALID_A)]);
      expectCode(
        refusalOf(() =>
          __psr1TestOnlySampleFreshEphemeral(bad.source, collidedE)
        ),
        "PSR1_RNG_FRESH_E_EXHAUSTION"
      );
      expect(bad.calls()).to.equal(PINNED_MAX_FRESH_E_RESAMPLES);

      // Worst case: every attempt spends its full inner bound. 8 x 64 = 512 draws,
      // never 513.
      const perAttempt = [...repeat(REJECT, 63), collided];
      const worst = scripted([...repeat(perAttempt, 8).flat(), value(VALID_A)]);
      expectCode(
        refusalOf(() =>
          __psr1TestOnlySampleFreshEphemeral(worst.source, collidedE)
        ),
        "PSR1_RNG_FRESH_E_EXHAUSTION"
      );
      expect(worst.calls()).to.equal(
        PINNED_MAX_FRESH_E_RESAMPLES * PINNED_MAX_E_SAMPLING_DRAWS
      );
      expect(worst.calls()).to.equal(512);

      // An inner exhaustion inside a resample surfaces as the INNER class, at 64.
      const inner = scripted([...repeat(REJECT, 64), value(VALID_A)]);
      expectCode(
        refusalOf(() =>
          __psr1TestOnlySampleFreshEphemeral(inner.source, collidedE)
        ),
        "PSR1_RNG_DEFENSIVE_EXHAUSTION"
      );
      expect(inner.calls()).to.equal(64);

      // A non-bigint collided E is refused before any draw.
      const none = scripted([value(VALID_A)]);
      expectCode(
        refusalOf(() =>
          __psr1TestOnlySampleFreshEphemeral(none.source, "1" as never)
        ),
        "PSR1_RNG_SCALAR_GENERATION_FAILURE"
      );
      expect(none.calls()).to.equal(0);
    });
  });

  describe("isolation, diagnostics, domain and cleanup (RN-19 … RN-22)", () => {
    it("RN-19 — the deterministic provider is test-only and never the default", () => {
      // The production entries take no provider, seed, bound or scalar.
      expect(samplePsr1V1EphemeralScalar.length).to.equal(0);
      expect(samplePsr1V1FreshEphemeral.length).to.equal(1);

      // Every export that accepts a byte source is a named test-only export.
      const exported = nodesOf(
        RNG_AST,
        (n) =>
          ts.isFunctionDeclaration(n) &&
          (ts.getCombinedModifierFlags(n as ts.Declaration) &
            ts.ModifierFlags.Export) !==
            0
      ) as ts.FunctionDeclaration[];
      for (const fn of exported) {
        const takesSource = fn.parameters.some(
          (p) => p.type?.getText() === "Psr1RandomByteSource"
        );
        if (takesSource)
          expect(fn.name?.text, "a source-taking export").to.match(
            /^__psr1TestOnly/
          );
      }
      expect(
        Object.keys(RNG).filter((k) => /provider|seed|override/i.test(k))
      ).to.deep.equal([]);

      // No environment, argv, config file or debug switch is consulted.
      for (const re of [
        /\bprocess\.env\b/,
        /\bprocess\.argv\b/,
        /\bNODE_ENV\b/,
        /\bgetenv\b/,
        /\breadFileSync\b/,
        /\brequire\s*\(/,
        /\bdebug\b/i,
      ])
        expect(re.test(RNG_CODE), `rng.ts matches ${re.source}`).to.equal(
          false
        );

      // The module holds no mutable binding a caller could rebind.
      const mutableTopLevel = RNG_AST.statements.filter(
        (st) =>
          ts.isVariableStatement(st) &&
          (st.declarationList.flags & ts.NodeFlags.Const) === 0
      );
      expect(mutableTopLevel, "top-level let/var in rng.ts").to.have.length(0);

      // Setting every plausible switch changes neither the bound nor the domain.
      const keys = [
        "NODE_ENV",
        "PSR1_RNG_PROVIDER",
        "PSR1_TEST_E",
        "PSR1_DETERMINISTIC_RNG",
        "PSR1_DEBUG",
        "PSR1_MAX_E_SAMPLING_DRAWS",
      ];
      const saved = keys.map((k) => process.env[k]);
      try {
        process.env.NODE_ENV = "test";
        process.env.PSR1_RNG_PROVIDER = "deterministic";
        process.env.PSR1_TEST_E = "1";
        process.env.PSR1_DETERMINISTIC_RNG = "1";
        process.env.PSR1_DEBUG = "1";
        process.env.PSR1_MAX_E_SAMPLING_DRAWS = "1000";
        const s = scripted([...repeat(REJECT, 64), value(VALID_A)]);
        expectCode(
          refusalOf(() => __psr1TestOnlySampleEphemeralScalar(s.source)),
          "PSR1_RNG_DEFENSIVE_EXHAUSTION"
        );
        expect(s.calls()).to.equal(64);
        const e = samplePsr1V1EphemeralScalar();
        expect(e).to.not.equal(1n);
        expect(e >= 1n && e <= PINNED_L - 1n).to.equal(true);
        expect(MAX_E_SAMPLING_DRAWS).to.equal(64);
      } finally {
        keys.forEach((k, i) => {
          if (saved[i] === undefined) delete process.env[k];
          else process.env[k] = saved[i];
        });
      }
    });

    it("RN-20 — no sampled or rejected scalar reaches any diagnostic", () => {
      const rejected = [PINNED_L, PINNED_L + 5n, PINNED_L + 987654321n];
      const collidedScalar = 0x5eed5eed5eed5eed5eed5eedn;
      const collidedE = psr1V1DeliveryEphemeralPublic(collidedScalar).value;
      const secrets = [
        ...rejected,
        VALID_A,
        VALID_B,
        collidedScalar,
        TWO_251 - 1n,
      ].flatMap(secretForms);
      const drawHex = [
        ...rejected.map((x) => be32(x).toString("hex")),
        "ff".repeat(32),
        "11".repeat(31),
        "11".repeat(33),
      ];

      const failures: { what: string; run: () => unknown }[] = [
        {
          what: "RN-2 throw after rejections",
          run: () =>
            __psr1TestOnlySampleEphemeralScalar(
              scripted([...rejected.map(value), { throws: new Error("boom") }])
                .source
            ),
        },
        {
          what: "RN-4 short",
          run: () =>
            __psr1TestOnlySampleEphemeralScalar(
              scripted([{ bytes: Buffer.alloc(31, 0x11) }]).source
            ),
        },
        {
          what: "RN-4 long",
          run: () =>
            __psr1TestOnlySampleEphemeralScalar(
              scripted([{ bytes: Buffer.alloc(33, 0x11) }]).source
            ),
        },
        {
          what: "RN-16 exhaustion",
          run: () =>
            __psr1TestOnlySampleEphemeralScalar(
              scripted([
                ...rejected.map(value),
                ...repeat({ bytes: Buffer.alloc(32, 0xff) }, 61),
              ]).source
            ),
        },
        {
          what: "RN-18 fresh-E exhaustion",
          run: () =>
            __psr1TestOnlySampleFreshEphemeral(
              scripted(repeat(value(collidedScalar), 8)).source,
              collidedE
            ),
        },
      ];
      for (const f of failures) {
        let caught: unknown;
        const { lines } = withConsoleCapture(() => {
          try {
            f.run();
          } catch (e: unknown) {
            caught = e;
          }
        });
        expect(caught, f.what).to.be.instanceOf(Psr1RngError);
        const surface = diagnosticSurface(caught) + "\n" + lines.join("\n");
        for (const s of [...secrets, ...drawHex])
          expect(
            surface.includes(s),
            `${f.what} leaks ${s.slice(0, 16)}…`
          ).to.equal(false);
        expect(lines, `${f.what} wrote to the console`).to.deep.equal([]);
      }

      // The success path writes nothing either, and returns the value only.
      const { result, lines } = withConsoleCapture(() =>
        __psr1TestOnlySampleEphemeralScalar(
          scripted([value(PINNED_L), value(VALID_A)]).source
        )
      );
      expect(result).to.equal(VALID_A);
      expect(lines).to.deep.equal([]);
      const prod = withConsoleCapture(() => samplePsr1V1EphemeralScalar());
      expect(prod.lines).to.deep.equal([]);
      expect(/\bconsole\./.test(RNG_CODE)).to.equal(false);
    });

    it("RN-21 — the accepted domain is exactly [1, l-1], with l imported, not re-declared", () => {
      // Edges: 1 and l-1 accepted; 0 and l rejected (RN-7, RN-8, RN-10, RN-11).
      expect(
        __psr1TestOnlyDrawCandidate(scripted([value(1n)]).source)
      ).to.equal(1n);
      expect(
        __psr1TestOnlyDrawCandidate(scripted([value(PINNED_L - 1n)]).source)
      ).to.equal(PINNED_L - 1n);
      expect(__psr1TestOnlyDrawCandidate(scripted([value(0n)]).source)).to.be
        .null;
      expect(__psr1TestOnlyDrawCandidate(scripted([value(PINNED_L)]).source)).to
        .be.null;

      // bit_length(l) == 251, and the width is asserted against the IMPORTED l at load.
      expect(PINNED_L.toString(2).length).to.equal(PINNED_CANDIDATE_BITS);
      expect(
        (1 << (PSR1_E_CANDIDATE_BITS - 8 * (PSR1_E_CANDIDATE_BYTES - 1))) - 1
      ).to.equal(PINNED_MSB_MASK);
      const loadGuards = RNG_AST.statements.filter(
        (st) =>
          ts.isIfStatement(st) &&
          identifiersIn(st.expression).includes("PSR1_E_CANDIDATE_BITS") &&
          identifiersIn(st.expression).includes("L")
      );
      expect(loadGuards, "the module-load width assertion").to.have.length(1);
      expect(
        ts.isThrowStatement(
          (loadGuards[0] as ts.IfStatement).thenStatement as ts.Statement
        )
      ).to.equal(true);

      // `l` is imported from delivery.ts; no second literal for it exists here.
      const lBinding = RNG_AST.statements.find(
        (st) =>
          ts.isVariableStatement(st) &&
          st.declarationList.declarations.some(
            (d) => ts.isIdentifier(d.name) && d.name.text === "L"
          )
      ) as ts.VariableStatement | undefined;
      expect(
        lBinding?.declarationList.declarations[0].initializer?.getText()
      ).to.equal("PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER");
      const bigLiterals = nodesOf(RNG_AST, (n) => ts.isBigIntLiteral(n)).filter(
        (n) =>
          BigInt((n as ts.BigIntLiteral).text.replace(/n$/, "")) > 1n << 64n
      );
      expect(bigLiterals, "a large bigint literal in rng.ts").to.have.length(0);
      expect(RNG_SOURCE.includes(PINNED_L.toString(10))).to.equal(false);
      expect(
        RNG_SOURCE.toLowerCase().includes(PINNED_L_BE_HEX.slice(2))
      ).to.equal(false);
    });

    it("RN-22 — owned buffers are overwritten on every iteration and every exit", () => {
      const assertAllWiped = (s: ScriptedSource, what: string): void => {
        expect(s.handed.length, what).to.be.greaterThan(0);
        s.handed.forEach((b, i) =>
          expect(
            allZero(b),
            `${what}: buffer ${i + 1} not overwritten`
          ).to.equal(true)
        );
      };

      // Success after rejections: every rejected AND the accepted buffer is wiped.
      const ok = scripted([...repeat(REJECT, 10), value(VALID_A)]);
      expect(__psr1TestOnlySampleEphemeralScalar(ok.source)).to.equal(VALID_A);
      assertAllWiped(ok, "success");

      // RN-2: the buffers handed before the throw.
      const thrown = scripted([
        ...repeat(REJECT, 3),
        { throws: new Error("x") },
      ]);
      expect(() => __psr1TestOnlySampleEphemeralScalar(thrown.source)).to.throw(
        Psr1RngError
      );
      assertAllWiped(thrown, "RN-2");

      // RN-4: a short and a long read are wiped before the refusal propagates, and a
      // non-Buffer view is wiped in place rather than through a copy.
      for (const r of [
        { bytes: Buffer.alloc(31, 0x33) },
        { bytes: Buffer.alloc(33, 0x33) },
        { view: new Uint8Array(20).fill(0x44) },
      ] as Response[]) {
        const s = scripted([r]);
        expect(() => __psr1TestOnlySampleEphemeralScalar(s.source)).to.throw(
          Psr1RngError
        );
        assertAllWiped(s, "RN-4");
      }
      const view = scripted([{ view: be32(VALID_A) }]);
      expect(__psr1TestOnlySampleEphemeralScalar(view.source)).to.equal(
        VALID_A
      );
      assertAllWiped(view, "32-byte view");

      // RN-16: all 64 rejected buffers.
      const ex = scripted(repeat({ bytes: Buffer.alloc(32, 0xff) }, 64));
      expect(() => __psr1TestOnlySampleEphemeralScalar(ex.source)).to.throw(
        Psr1RngError
      );
      assertAllWiped(ex, "RN-16");
      expect(ex.handed).to.have.length(64);

      // RN-18: every buffer across all eight collided attempts.
      const collidedScalar = 777n;
      const fr = scripted(repeat(value(collidedScalar), 8));
      expect(() =>
        __psr1TestOnlySampleFreshEphemeral(
          fr.source,
          psr1V1DeliveryEphemeralPublic(collidedScalar).value
        )
      ).to.throw(Psr1RngError);
      assertAllWiped(fr, "RN-18");

      // No deliberate persistence: the seam imports no filesystem, holds no mutable
      // module state (RN-19), and accumulates no candidate into a collection.
      expect(
        importsOf(RNG_AST).some((i) => /^(fs|os|path)$/.test(i.from))
      ).to.equal(false);
      expect(/\.push\(/.test(RNG_CODE)).to.equal(false);
      // The prover's failure-exit cleanup is F-03's and is exercised in F-09.
    });
  });
});
