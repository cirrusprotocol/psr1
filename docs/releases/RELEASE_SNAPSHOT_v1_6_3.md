# Release Snapshot — v1.6.3 / Devnet Known-Good

> Update this file after every intentional deployment. The deploy slot and
> trimmed hash recorded here are the reference values used in
> `docs/INCIDENT_RESPONSE.md` IR-4 Step 3 to detect unauthorized binary
> replacement.

---

## Program identity

| Field | Value |
|---|---|
| **Program ID** | `E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq` |
| **Network** | Solana devnet |
| **ProgramData address** | `d3kshFEFsEf5HpDwamAfq5jzbpDkCBGheWzwNQPwbh9` |
| **Upgrade authority** | `GdiRFMEZs9Tpt3sbTEgg5o1x1aPVC4fy236S64mNrpax` |
| **Last Deployed In Slot** | `465568933` |
| **On-chain data length** | `307840` bytes (includes zero-padded extension from `solana program extend`) |
| **Local `.so` trimmed SHA-256** | `45411a75943950a1450f67a120f680972d0a100a3c9937677003ffb7c1671591` |

---

## Binary verification

The on-chain `ProgramData` account may be larger than the local `.so` file because
`solana program extend` pads it with trailing zero bytes. Always compare only the
program payload prefix — do not hash the full downloaded file.

```bash
rm -f downloaded.so downloaded.trimmed.so
solana program dump E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq downloaded.so \
  --url https://api.devnet.solana.com
LOCAL_SIZE=$(wc -c < target/deploy/shielded_pool_anchor.so)
cmp -n "$LOCAL_SIZE" downloaded.so target/deploy/shielded_pool_anchor.so && echo "PREFIX_MATCH=YES"
head -c "$LOCAL_SIZE" downloaded.so > downloaded.trimmed.so
sha256sum downloaded.trimmed.so target/deploy/shielded_pool_anchor.so
rm -f downloaded.so downloaded.trimmed.so
```

Expected output:
```
PREFIX_MATCH=YES
45411a75943950a1450f67a120f680972d0a100a3c9937677003ffb7c1671591  downloaded.trimmed.so
45411a75943950a1450f67a120f680972d0a100a3c9937677003ffb7c1671591  target/deploy/shielded_pool_anchor.so
```

Both trimmed hashes must match the value in the table above. If `cmp` fails or
the hashes differ, the on-chain binary does not match this build — treat as a
potential unauthorized upgrade and follow `docs/INCIDENT_RESPONSE.md` IR-4.

---

## Program show output (at time of snapshot)

```
Program Id: E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq
Owner: BPFLoaderUpgradeab1e11111111111111111111111
ProgramData Address: d3kshFEFsEf5HpDwamAfq5jzbpDkCBGheWzwNQPwbh9
Authority: GdiRFMEZs9Tpt3sbTEgg5o1x1aPVC4fy236S64mNrpax
Last Deployed In Slot: 465568933
Data Length: 307840 (0x4b280) bytes
Balance: 2.14377048 SOL
```

---

## Maintenance

After each intentional deployment, update this file:

1. Run `solana program show E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq --url https://api.devnet.solana.com`
2. Record the new `Last Deployed In Slot` and `Data Length`.
3. Run the binary verification commands above and record the new trimmed SHA-256.
4. Update `docs/INCIDENT_RESPONSE.md` IR-4 Step 3 to match.
5. Commit both files in the same commit as the deployment record.
