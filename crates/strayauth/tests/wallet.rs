//! Smart wallets: contracts that approve calls with their own `__check_auth`.

mod common;

use ed25519_dalek::{Signer as _, SigningKey};
use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractimpl, contracttype,
    crypto::Hash,
    testutils::Address as _,
    token::StellarAssetClient,
    Address, BytesN, Env, IntoVal, Vec,
};
use strayauth::{Call, Probe, ProbeError, Unsupported, Verdict};
use vault_loose::VaultLoose;
use vault_tied::VaultTied;

#[contracterror]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
enum WalletError {
    WrongPassword = 1,
    NotAllowed = 2,
    Expired = 3,
}

/// Approves whatever comes with the right number. Real wallets check signatures.
#[contract]
struct Wallet;

#[contractimpl]
impl CustomAccountInterface for Wallet {
    type Signature = u32;
    type Error = WalletError;

    fn __check_auth(
        _env: Env,
        _payload: Hash<32>,
        password: u32,
        _contexts: Vec<Context>,
    ) -> Result<(), WalletError> {
        if password == 7 {
            Ok(())
        } else {
            Err(WalletError::WrongPassword)
        }
    }
}

fn deposit<'a>(register: fn(&Env, &Address) -> Address) -> Probe<'a, common::Vault> {
    Probe::new(
        move |env| {
            let user = env.register(Wallet, ());
            let token = env
                .register_stellar_asset_contract_v2(Address::generate(env))
                .address();
            StellarAssetClient::new(env, &token).mint(&user, &common::START);
            let vault = register(env, &token);
            common::Vault { user, token, vault }
        },
        |env, s| Call::new(env, &s.vault, "deposit", (&s.user, 100_i128).into_val(env)).unwrap(),
    )
}

fn loose(env: &Env, token: &Address) -> Address {
    env.register(VaultLoose, (token.clone(),))
}

fn tied(env: &Env, token: &Address) -> Address {
    env.register(VaultTied, (token.clone(),))
}

#[test]
fn a_deployed_wallet_is_an_error_until_its_signature_is_assumed() {
    let error = deposit(loose).run().unwrap_err();
    assert!(
        matches!(
            error,
            ProbeError::Unsupported(_, Unsupported::DeployedContract)
        ),
        "{error:?}"
    );
}

#[test]
fn an_assumed_wallet_leaves_the_same_stray_transfer() {
    let report = deposit(loose)
        .assume_signed_by(|s| s.user.clone())
        .invariant("backed", common::backed)
        .run()
        .unwrap();
    assert_eq!(
        report.findings[0].verdict,
        Verdict::Broken(vec!["backed".to_string()])
    );
    assert_eq!(report.findings[0].call_still_works, Some(false));
    let written = &report.findings[0].differences;
    assert_eq!(
        written.len(),
        1,
        "replacing the wallet is not a difference: {written:?}"
    );
}

#[test]
fn an_assumed_wallet_with_a_tied_deposit_is_clean() {
    deposit(tied)
        .assume_signed_by(|s| s.user.clone())
        .run()
        .unwrap()
        .assert_no_stray_auth();
}

#[contracttype]
#[derive(Clone)]
enum Ed25519Key {
    PublicKey,
}

/// Verifies a real ed25519 signature over the authorization payload, with no policy limits.
#[contract]
struct Ed25519Wallet;

#[contractimpl]
impl Ed25519Wallet {
    pub fn __constructor(env: Env, public_key: BytesN<32>) {
        env.storage()
            .instance()
            .set(&Ed25519Key::PublicKey, &public_key);
    }
}

#[contractimpl]
impl CustomAccountInterface for Ed25519Wallet {
    type Signature = BytesN<64>;
    type Error = WalletError;

    fn __check_auth(
        env: Env,
        payload: Hash<32>,
        signature: BytesN<64>,
        _contexts: Vec<Context>,
    ) -> Result<(), WalletError> {
        let key: BytesN<32> = env
            .storage()
            .instance()
            .get(&Ed25519Key::PublicKey)
            .ok_or(WalletError::WrongPassword)?;
        env.crypto()
            .ed25519_verify(&key, &payload.into(), &signature);
        Ok(())
    }
}

#[contracttype]
#[derive(Clone)]
enum PolicyKey {
    Allowed,
}

/// Approves calls only when the entry starts at the allowed contract.
#[contract]
struct OuterOnlyWallet;

#[contractimpl]
impl OuterOnlyWallet {
    pub fn __constructor(env: Env, allowed: Address) {
        env.storage().instance().set(&PolicyKey::Allowed, &allowed);
    }
}

#[contractimpl]
impl CustomAccountInterface for OuterOnlyWallet {
    type Signature = u32;
    type Error = WalletError;

    fn __check_auth(
        env: Env,
        _payload: Hash<32>,
        password: u32,
        contexts: Vec<Context>,
    ) -> Result<(), WalletError> {
        if password != 7 {
            return Err(WalletError::WrongPassword);
        }
        let allowed: Address = env
            .storage()
            .instance()
            .get(&PolicyKey::Allowed)
            .ok_or(WalletError::NotAllowed)?;
        match contexts.get(0) {
            Some(Context::Contract(context)) if context.contract == allowed => Ok(()),
            _ => Err(WalletError::NotAllowed),
        }
    }
}

#[contracttype]
#[derive(Clone)]
enum DeadlineKey {
    Until,
}

/// Approves calls only up to a ledger sequence number.
#[contract]
struct DeadlineWallet;

#[contractimpl]
impl DeadlineWallet {
    pub fn __constructor(env: Env, until: u32) {
        env.storage().instance().set(&DeadlineKey::Until, &until);
    }
}

#[contractimpl]
impl CustomAccountInterface for DeadlineWallet {
    type Signature = u32;
    type Error = WalletError;

    fn __check_auth(
        env: Env,
        _payload: Hash<32>,
        password: u32,
        _contexts: Vec<Context>,
    ) -> Result<(), WalletError> {
        if password != 7 {
            return Err(WalletError::WrongPassword);
        }
        let until: u32 = env
            .storage()
            .instance()
            .get(&DeadlineKey::Until)
            .ok_or(WalletError::Expired)?;
        if env.ledger().sequence() <= until {
            Ok(())
        } else {
            Err(WalletError::Expired)
        }
    }
}

struct SignedVault {
    vault: common::Vault,
    key: SigningKey,
}

fn ed25519_deposit<'a>(register: fn(&Env, &Address) -> Address) -> Probe<'a, SignedVault> {
    Probe::new(
        move |env| {
            let key = SigningKey::from_bytes(&[11; 32]);
            let public = BytesN::from_array(env, &key.verifying_key().to_bytes());
            let user = env.register(Ed25519Wallet, (public,));
            let token = env
                .register_stellar_asset_contract_v2(Address::generate(env))
                .address();
            StellarAssetClient::new(env, &token).mint(&user, &common::START);
            let vault = register(env, &token);
            SignedVault {
                vault: common::Vault { user, token, vault },
                key,
            }
        },
        |env, s| {
            Call::new(
                env,
                &s.vault.vault,
                "deposit",
                (&s.vault.user, 100_i128).into_val(env),
            )
            .unwrap()
        },
    )
}

#[test]
fn a_signed_wallet_without_limits_leaves_the_transfer_detached_and_spends_the_nonce() {
    let report = ed25519_deposit(loose)
        .signed_by(
            |s| s.vault.user.clone(),
            |env, s, payload| BytesN::from_array(env, &s.key.sign(payload).to_bytes()),
        )
        .run()
        .unwrap();
    assert_eq!(report.findings[0].verdict, Verdict::Detached);
    assert_eq!(report.findings[0].call_still_works, Some(false));
}

#[test]
fn a_wrong_signature_fails_confirmation_because_check_auth_runs() {
    let wrong = SigningKey::from_bytes(&[22; 32]);
    let error = ed25519_deposit(loose)
        .signed_by(
            |s| s.vault.user.clone(),
            move |env, _s, payload| BytesN::from_array(env, &wrong.sign(payload).to_bytes()),
        )
        .run()
        .unwrap_err();
    assert!(matches!(error, ProbeError::NotEnforceable(_)), "{error:?}");
}

#[test]
fn a_signed_wallet_with_a_tied_deposit_is_clean() {
    ed25519_deposit(tied)
        .signed_by(
            |s| s.vault.user.clone(),
            |env, s, payload| BytesN::from_array(env, &s.key.sign(payload).to_bytes()),
        )
        .run()
        .unwrap()
        .assert_no_stray_auth();
}

#[test]
fn a_wallet_that_only_allows_the_outer_contract_accepts_tied_and_refuses_loose() {
    let probe = |register: fn(&Env, &Address) -> Address| {
        Probe::new(
            move |env| {
                let token = env
                    .register_stellar_asset_contract_v2(Address::generate(env))
                    .address();
                let vault = register(env, &token);
                let user = env.register(OuterOnlyWallet, (vault.clone(),));
                StellarAssetClient::new(env, &token).mint(&user, &common::START);
                common::Vault { user, token, vault }
            },
            |env, s| {
                Call::new(env, &s.vault, "deposit", (&s.user, 100_i128).into_val(env)).unwrap()
            },
        )
        .signed_by(|s| s.user.clone(), |_env, _s, _payload| 7_u32)
    };

    // With a tied deposit, the entry starts at the vault, so the wallet approves it.
    probe(tied).run().unwrap().assert_no_stray_auth();

    // With a loose deposit, the entry starts at the token's transfer, so the wallet's
    // `__check_auth` rejects it during confirmation.
    let error = probe(loose).run().unwrap_err();
    assert!(matches!(error, ProbeError::NotEnforceable(_)), "{error:?}");
}

#[test]
fn a_wallet_rule_that_rejects_a_later_replay_makes_the_stray_transfer_refused() {
    let probe = || {
        Probe::new(
            |env| {
                let until = env.ledger().sequence();
                let user = env.register(DeadlineWallet, (until,));
                let token = env
                    .register_stellar_asset_contract_v2(Address::generate(env))
                    .address();
                StellarAssetClient::new(env, &token).mint(&user, &common::START);
                let vault = loose(env, &token);
                common::Vault { user, token, vault }
            },
            |env, s| {
                Call::new(env, &s.vault, "deposit", (&s.user, 100_i128).into_val(env)).unwrap()
            },
        )
        .signed_by(|s| s.user.clone(), |_env, _s, _payload| 7_u32)
    };

    let at_once = probe().run().unwrap();
    assert_eq!(at_once.findings[0].verdict, Verdict::Detached);

    let later = probe().later(10).run().unwrap();
    assert!(
        matches!(later.findings[0].verdict, Verdict::Refused(_)),
        "{:?}",
        later.findings[0].verdict
    );
}
