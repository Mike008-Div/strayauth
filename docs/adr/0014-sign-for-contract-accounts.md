# 14. Sign for contract accounts with a closure

Status: accepted, 2026-12-31

## Context

`Probe::assume_signed_by` replaces a deployed contract account (such as a smart wallet) with a
mock contract that approves every authorization. That lets a probe replay stray entries, but it
removes the wallet's own `__check_auth` from the scenario, so the wallet's signature checks and
policy rules are never tested.

Every smart wallet chooses its own `CustomAccountInterface::Signature` type — a `u32`, a
`BytesN<64>`, a `Vec` of signer signatures, or a custom `#[contracttype]` struct — and produces
that value from the 32-byte authorization payload hash and whatever keys the test holds.

## Decision

Add `Probe::signed_by(who, sign)` alongside `assume_signed_by`:

```rust
pub fn signed_by<T>(
    self,
    who: impl Fn(&S) -> Address + 'a,
    sign: impl Fn(&Env, &S, &[u8; 32]) -> T + 'a,
) -> Self
where
    T: IntoVal<Env, Val>,
```

- `who` picks the contract address out of the scenario state `S`, matching `assume_signed_by` and
  `submitted_by`.
- `sign` receives `&Env` (needed to build Soroban values like `BytesN<64>` or `Vec`), `&S` (so
  the test can keep keys or secrets in the scenario state), and `&[u8; 32]` (the SHA-256 payload
  hash the host passes to `__check_auth`).
- The return type is any `T: IntoVal<Env, Val>`, which covers every Soroban contract type without
  making callers build `xdr::ScVal` by hand. The probe converts `T` to `ScVal` immediately and
  leaves the deployed contract untouched on the ledger, so its own `__check_auth` runs during
  confirmation and every replay, with the same nonces as classic accounts.

## Consequences

- Wallets are tested with their real `__check_auth`, including cryptographic verification and
  policy checks.
- Nonce tracking stays unchanged: replays reuse the entry's position as its nonce, so
  `call_still_works` keeps its meaning.
- Any wallet whose signature type implements `IntoVal<Env, Val>` works without library support for
  that specific wallet.

## Rejected

- **Returning `xdr::ScVal` from `sign`.** Forces every test to construct XDR manually instead of
  returning the wallet's own `Signature` type.
- **Passing `Hash<32>` instead of `&[u8; 32]`.** Signing crates such as `ed25519-dalek` sign byte
  slices directly; callers who need `BytesN<32>` or `Hash<32>` can build one from `&Env` and
  `&[u8; 32]`.
- **Omitting `&Env` or `&S`.** Without `&Env`, callers cannot construct `BytesN` or `Vec`
  signatures; without `&S`, keys created in `setup` cannot be reached.
