//! `strayauth replay`: probe a transaction against the state of a live network, locally.

use crate::{
    rpc::{self, Found, RpcError, Transport},
    tx::ContractTx,
};
use soroban_sdk::{
    testutils::{HostError, Ledger as _, SnapshotSource},
    xdr::{
        ContractDataDurability, ContractExecutable, LedgerEntry, LedgerEntryData, LedgerKey,
        LedgerKeyAccount, LedgerKeyContractCode, LedgerKeyContractData, ScAddress, ScVal,
        SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
    },
    Address, Bytes, Env,
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};
use strayauth::{LedgerSnapshot, Probe, ProbeError, Report};

/// The check could not be done.
#[derive(Debug, PartialEq, Eq)]
pub enum ReplayError {
    Rpc(RpcError),
    Probe(ProbeError),
    /// The network runs a newer protocol than the host inside this program.
    Protocol {
        network: u32,
        supported: u32,
    },
    /// Every run used entries that changed before it was over.
    Changing,
}

/// How often the call is probed before giving up on a ledger that keeps changing.
const RUNS: u32 = 3;

impl std::fmt::Display for ReplayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rpc(error) => error.fmt(f),
            Self::Probe(error) => error.fmt(f),
            Self::Protocol { network, supported } => write!(
                f,
                "the network runs protocol {network}, and this version of strayauth knows the \
                 rules up to protocol {supported}. Update strayauth"
            ),
            Self::Changing => write!(
                f,
                "the ledger kept changing while it was read, in {RUNS} runs out of {RUNS}, so there is no \
                 result. This happens with contracts that are used a lot. Trying again may help"
            ),
        }
    }
}

impl std::error::Error for ReplayError {}

/// Fetches entries the first time they are needed and keeps them for later runs.
struct Remote<T> {
    rpc: Rc<T>,
    /// Entries that were fetched together before the call. Each one moves to `cache` when it is used, so
    /// that a change to an entry which nobody read does not count.
    ahead: RefCell<BTreeMap<LedgerKey, Found>>,
    cache: RefCell<BTreeMap<LedgerKey, Found>>,
    failure: RefCell<Option<RpcError>>,
}

impl<T: Transport> SnapshotSource for Remote<T> {
    fn get(
        &self,
        key: &Rc<LedgerKey>,
    ) -> Result<Option<(Rc<LedgerEntry>, Option<u32>)>, HostError> {
        let share = |found: &Found| found.clone().map(|(entry, live)| (Rc::new(entry), live));
        if let Some(found) = self.cache.borrow().get(key.as_ref()) {
            return Ok(share(found));
        }
        if self.failure.borrow().is_some() {
            return Ok(None);
        }
        let ahead = self.ahead.borrow_mut().remove(key.as_ref());
        match ahead.map_or_else(|| rpc::ledger_entry(&*self.rpc, key), Ok) {
            Ok(found) => {
                let shared = share(&found);
                self.cache.borrow_mut().insert((**key).clone(), found);
                Ok(shared)
            }
            Err(error) => {
                // The SDK panics when a source returns an error, so remember it and say
                // "missing". `run` discards every result once a failure is recorded.
                *self.failure.borrow_mut() = Some(error);
                Ok(None)
            }
        }
    }
}

impl<T: Transport> Remote<T> {
    /// Fetch what the call is sure to need in two requests: the contracts and accounts that the
    /// transaction names, and then the code of those contracts. Everything else waits for `get`.
    fn fetch_ahead(&self, tx: &ContractTx) -> Result<(), RpcError> {
        let named: BTreeSet<LedgerKey> = named(tx).into_iter().filter_map(entry_of).collect();
        let found = self.fetch(named)?;
        self.fetch(found.iter().filter_map(code_of).collect())?;
        Ok(())
    }

    /// Fetch these entries in one request, or in none if there are no keys.
    fn fetch(&self, keys: BTreeSet<LedgerKey>) -> Result<Vec<Found>, RpcError> {
        let keys: Vec<LedgerKey> = keys.into_iter().collect();
        let found = rpc::ledger_entries(&*self.rpc, &keys)?;
        let entries = keys.into_iter().zip(found.iter().cloned());
        self.ahead.borrow_mut().extend(entries);
        Ok(found)
    }

    /// Whether what was used is not the state of the ledger `sequence`, or has changed since it was read.
    fn has_changed(&self, sequence: u32) -> Result<bool, RpcError> {
        let cache = self.cache.borrow();
        let keys: Vec<LedgerKey> = cache.keys().cloned().collect();
        let now = rpc::ledger_entries(&*self.rpc, &keys)?;
        let newer = |found: &Found| {
            found
                .as_ref()
                .is_some_and(|(entry, _)| entry.last_modified_ledger_seq > sequence)
        };
        Ok(now.iter().ne(cache.values()) || now.iter().any(newer))
    }
}

/// The called contract, the addresses among its arguments, and those in the attached entries.
fn named(tx: &ContractTx) -> Vec<&ScAddress> {
    fn contracts<'a>(call: &'a SorobanAuthorizedInvocation, into: &mut Vec<&'a ScAddress>) {
        if let SorobanAuthorizedFunction::ContractFn(args) = &call.function {
            into.push(&args.contract_address);
        }
        for inner in call.sub_invocations.iter() {
            contracts(inner, into);
        }
    }
    let call = tx.call.as_xdr();
    let mut named = vec![&call.contract_address];
    named.extend(call.args.iter().filter_map(|arg| match arg {
        ScVal::Address(address) => Some(address),
        _ => None,
    }));
    for entry in tx.auth.iter() {
        contracts(&entry.root_invocation, &mut named);
    }
    named
}

/// The entry that has to exist for an address to be used: the account, or the contract's instance.
fn entry_of(address: &ScAddress) -> Option<LedgerKey> {
    match address {
        ScAddress::Account(id) => Some(LedgerKey::Account(LedgerKeyAccount {
            account_id: id.clone(),
        })),
        ScAddress::Contract(_) => Some(LedgerKey::ContractData(LedgerKeyContractData {
            contract: address.clone(),
            key: ScVal::LedgerKeyContractInstance,
            durability: ContractDataDurability::Persistent,
        })),
        _ => None,
    }
}

/// The code that a contract's instance names by its hash. Asset contracts are part of the host and have none.
/// Whatever another kind needs is fetched on demand.
fn code_of(found: &Found) -> Option<LedgerKey> {
    let (entry, _) = found.as_ref()?;
    let LedgerEntryData::ContractData(data) = &entry.data else {
        return None;
    };
    let ScVal::ContractInstance(instance) = &data.val else {
        return None;
    };
    match &instance.executable {
        ContractExecutable::Wasm(hash) => Some(LedgerKey::ContractCode(LedgerKeyContractCode {
            hash: hash.clone(),
        })),
        _ => None,
    }
}

/// Probe the call in `tx` against the network behind `rpc`.
///
/// Detached parts are submitted `later` ledgers after the current one. The contracts in
/// `assume_signed` approve everything. If the ledger changes on the way, everything is done again.
pub fn run(
    rpc: impl Transport + 'static,
    tx: &ContractTx,
    later: u32,
    assume_signed: &[ScAddress],
) -> Result<Report, ReplayError> {
    let rpc = Rc::new(rpc);
    for _ in 0..RUNS {
        if let Some(outcome) = attempt(&rpc, tx, later, assume_signed)? {
            return outcome.map_err(ReplayError::Probe);
        }
    }
    Err(ReplayError::Changing)
}

/// Probe the call in `tx` against a ledger saved in a file, such as one that `stellar snapshot create`
/// writes. Nothing is read over the network, so the same file always gives the same report, also after
/// the ledger is gone from every server.
pub fn run_on_file(
    ledger: LedgerSnapshot,
    tx: &ContractTx,
    later: u32,
    assume_signed: &[ScAddress],
) -> Result<Report, ReplayError> {
    // The same check as over RPC. The host would stop with a panic instead of an error.
    let supported = Env::default().ledger().get().protocol_version;
    if ledger.protocol_version > supported {
        return Err(ReplayError::Protocol {
            network: ledger.protocol_version,
            supported,
        });
    }
    let call = tx.call.clone();
    let mut probe = Probe::new(Env::clone, move |_, _| call.clone())
        .on_ledger(ledger)
        .later(later);
    for wallet in assume_signed {
        probe = probe.assume_signed_by(move |env| address(env, wallet));
    }
    probe.run().map_err(ReplayError::Probe)
}

/// One run with a new copy of the ledger. `None` if the copy is not the state of one ledger.
fn attempt<T: Transport + 'static>(
    rpc: &Rc<T>,
    tx: &ContractTx,
    later: u32,
    assume_signed: &[ScAddress],
) -> Result<Option<Result<Report, ProbeError>>, ReplayError> {
    let env = Env::default();
    let sha256 = |bytes: &[u8]| {
        env.crypto()
            .sha256(&Bytes::from_slice(&env, bytes))
            .to_array()
    };
    let info = rpc::ledger_info(&**rpc, sha256).map_err(ReplayError::Rpc)?;
    let supported = env.ledger().get().protocol_version;
    if info.protocol_version > supported {
        return Err(ReplayError::Protocol {
            network: info.protocol_version,
            supported,
        });
    }
    let sequence = info.sequence_number;
    let remote = Rc::new(Remote {
        rpc: rpc.clone(),
        ahead: RefCell::default(),
        cache: RefCell::default(),
        failure: RefCell::default(),
    });
    remote.fetch_ahead(tx).map_err(ReplayError::Rpc)?;
    let call = tx.call.clone();
    let mut probe = Probe::new(Env::clone, move |_, _| call.clone())
        .on_source(remote.clone(), info)
        .later(later);
    for wallet in assume_signed {
        probe = probe.assume_signed_by(move |env| address(env, wallet));
    }
    let outcome = probe.run();
    // A failed lookup looks like missing state to the host. Report it as what it is, so a
    // network problem can never turn into a clean result.
    if let Some(error) = remote.failure.borrow_mut().take() {
        return Err(ReplayError::Rpc(error));
    }
    // An error of the probe is checked as well: the mixed copy may have caused it.
    let changed = remote.has_changed(sequence).map_err(ReplayError::Rpc)?;
    Ok((!changed).then_some(outcome))
}

fn address(env: &Env, address: &ScAddress) -> Address {
    Address::from_str(env, &address.to_string())
}

/// The report `strayauth replay` prints.
pub fn text(tx: &ContractTx, report: &Report, allow: &[&str], full_addresses: bool) -> String {
    let shown = report.display_allowing(allow);
    let mut out = match full_addresses {
        true => format!("{shown:#}"),
        false => shown.to_string(),
    };
    if report
        .detached()
        .any(|finding| finding.entry.authorizer == tx.source)
    {
        out += "note: this authorizer is also the transaction source. While they sign and submit \
                the transaction\n      themselves, nothing can be taken out of it. The finding \
                applies when someone else submits it.\n";
    }
    out
}

/// Declared here and not in `tests`, because the path would start in a folder that does not exist.
#[cfg(test)]
#[path = "../tests/support/ledger.rs"]
mod ledger;

#[cfg(test)]
mod tests {
    use super::{
        ledger::{answer, saved, VAULT},
        *,
    };
    use crate::tx::{
        decode,
        tests::{envelope, invoke},
    };
    use serde_json::Value;
    use soroban_sdk::{
        testutils::Address as _,
        xdr::{
            ContractId, Hash, Limits, ReadXdr, SorobanAuthorizationEntry, SorobanCredentials, VecM,
        },
    };
    use std::cell::Cell;
    use strayauth::{Call, Kind, LedgerSnapshot, Verdict};

    #[test]
    fn a_ledger_file_gives_the_same_report_as_rpc() {
        let (server, tx) = server(u32::MAX);
        let ledger = server.ledger.borrow().clone();
        let from_file = run_on_file(ledger, &tx, 0, &[]).unwrap();
        let over_rpc = run(server, &tx, 0, &[]).unwrap();
        assert_eq!(from_file.findings.len(), 1);
        assert_eq!(from_file.findings[0].verdict, over_rpc.findings[0].verdict);
        assert_eq!(
            from_file.findings[0].differences,
            over_rpc.findings[0].differences
        );
        assert_eq!(from_file.to_string(), over_rpc.to_string());
    }

    /// What happens on the network after an answer about these keys.
    type Event = Box<dyn Fn(&[LedgerKey], &mut LedgerSnapshot)>;

    /// Serves a saved ledger the way an RPC server would.
    struct Server {
        ledger: RefCell<LedgerSnapshot>,
        lookups: Rc<Cell<u32>>,
        /// How often the ledger number was asked for, which each run does once.
        runs: Rc<Cell<u32>>,
        fail_after: u32,
        event: Event,
    }

    impl Transport for Server {
        fn request(&self, method: &str, params: Value) -> Result<Value, RpcError> {
            let mut ledger = self.ledger.borrow_mut();
            if method == "getLatestLedger" {
                self.runs.set(self.runs.get() + 1);
            }
            if method != "getLedgerEntries" {
                return Ok(answer(&ledger, method, &params));
            }
            self.lookups.set(self.lookups.get() + 1);
            if self.lookups.get() > self.fail_after {
                return Err(RpcError("server went away".to_string()));
            }
            let entries = answer(&ledger, method, &params);
            let texts = params["keys"].as_array().unwrap().iter();
            let keys: Vec<LedgerKey> = texts
                .map(|text| {
                    LedgerKey::from_xdr_base64(text.as_str().unwrap(), Limits::none()).unwrap()
                })
                .collect();
            (self.event)(&keys, &mut ledger);
            Ok(entries)
        }
    }

    fn server(fail_after: u32) -> (Server, ContractTx) {
        server_for(fail_after, Address::generate)
    }

    fn server_for(fail_after: u32, user: fn(&Env) -> Address) -> (Server, ContractTx) {
        let saved = saved(user);
        let call = saved.deposit.as_xdr().clone();
        let tx = decode(&envelope(1, None, invoke(call, vec![]))).unwrap();
        (
            Server {
                ledger: RefCell::new(saved.ledger),
                lookups: Rc::default(),
                runs: Rc::default(),
                fail_after,
                event: Box::new(|_, _| {}),
            },
            tx,
        )
    }

    #[test]
    fn finds_the_stray_transfer_of_a_wasm_vault() {
        let (server, tx) = server(u32::MAX);
        let lookups = server.lookups.clone();
        let report = run(server, &tx, 0, &[]).unwrap();
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].verdict, Verdict::Detached);
        let differences = &report.findings[0].differences;
        assert_eq!(
            differences.len(),
            1,
            "only the shares are missing: {differences:?}"
        );
        assert_eq!(differences[0].kind, Kind::Missing);
        assert!(
            lookups.get() < 20,
            "entries should be cached, got {} lookups",
            lookups.get()
        );
        assert!(!text(&tx, &report, &[], false).contains("note:"));
        let table = crate::markdown::replay(&tx, &report, &[]);
        let row = table.lines().last().unwrap();
        assert!(row.starts_with("| ❌ | C"), "{row}");
        // The cell where the entry starts names the amount and the whole recipient: the vault.
        let vault = report.call.as_xdr().contract_address.to_string();
        assert!(
            row.ends_with(&format!(
                "&#46;transfer, transfers 100 to {vault} | goes through, and the whole call no longer \
                 works afterwards |"
            )),
            "{row}"
        );
        let json = crate::json::replay(&tx, &report, &[]);
        assert_eq!(json["version"], 1);
        assert_eq!(json["findings"][0]["verdict"], "detached");
        assert_eq!(json["findings"][0]["accepted"], false);
        assert_eq!(json["findings"][0]["root"]["function"], "transfer");
        let difference = &json["findings"][0]["differences"][0];
        assert_eq!(difference["kind"], "missing");
        assert_eq!(difference["before"], serde_json::Value::Null);
        assert_eq!(difference["intended"], "100");
        assert_eq!(difference["detached"], serde_json::Value::Null);
        assert!(text(&tx, &report, &[], false)
            .contains("\n               none before, 100 as intended, none after the replay\n"));
        assert_eq!(json["findings"][0]["callStillWorks"], false);
    }

    #[test]
    fn a_failing_server_is_never_a_clean_result() {
        let (probe, tx) = server(u32::MAX);
        let lookups = probe.lookups.clone();
        run(probe, &tx, 0, &[]).unwrap();
        for fail_after in 0..lookups.get() {
            let (server, tx) = server(fail_after);
            let error = run(server, &tx, 0, &[]).unwrap_err();
            assert!(
                matches!(error, ReplayError::Rpc(_)),
                "after {fail_after}: {error:?}"
            );
        }
    }

    #[test]
    fn what_the_transaction_names_comes_in_two_requests() {
        let (mut server, tx) = server(u32::MAX);
        let (lookups, asked) = (server.lookups.clone(), Rc::new(RefCell::new(vec![])));
        let requests = asked.clone();
        server.event = Box::new(move |keys, _| requests.borrow_mut().push(keys.to_vec()));
        run(server, &tx, 0, &[]).unwrap();
        let asked = asked.borrow();
        let call = tx.call.as_xdr();
        assert!(asked[0].contains(&entry_of(&call.contract_address).unwrap()));
        assert!(asked[1]
            .iter()
            .all(|key| matches!(key, LedgerKey::ContractCode(_))));
        // The last request is the second look at every entry that was used. When each of them had a request
        // of its own, that made one more than there are entries.
        let before = asked.last().unwrap().len() + 1;
        let now = lookups.get() as usize;
        assert!(now < before, "{now} requests, and {before} before");
    }

    /// The transaction names a contract that the call never touches, and somebody else uses it meanwhile.
    #[test]
    fn a_change_to_an_entry_that_was_not_used_does_not_start_the_run_again() {
        let (mut server, mut tx) = server(u32::MAX);
        let runs = server.runs.clone();
        let vault = entry_of(&tx.call.as_xdr().contract_address).unwrap();
        let mut call = tx.call.as_xdr().clone();
        call.contract_address = ScAddress::Contract(ContractId(Hash([7; 32])));
        let unused = entry_of(&call.contract_address).unwrap();
        let ledger = server.ledger.get_mut();
        let (_, copy) = ledger
            .ledger_entries
            .iter()
            .find(|(k, _)| **k == vault)
            .unwrap();
        let copy = copy.clone();
        ledger.ledger_entries.push((Box::new(unused.clone()), copy));
        tx.auth.push(SorobanAuthorizationEntry {
            credentials: SorobanCredentials::SourceAccount,
            root_invocation: SorobanAuthorizedInvocation {
                function: SorobanAuthorizedFunction::ContractFn(call),
                sub_invocations: VecM::default(),
            },
        });
        let asked = Rc::new(Cell::new(0));
        let times = asked.clone();
        server.event = Box::new(move |keys, ledger| {
            if keys.contains(&unused) {
                times.set(times.get() + 1);
                ledger.sequence_number += 1;
                let now = ledger.sequence_number;
                let (_, (entry, _)) = ledger.ledger_entries.last_mut().unwrap();
                entry.last_modified_ledger_seq = now;
            }
        });
        let report = run(server, &tx, 0, &[]).unwrap();
        assert_eq!(report.findings[0].verdict, Verdict::Detached);
        assert_eq!((asked.get(), runs.get()), (1, 1));
    }

    /// The entry with the user's tokens. Every run of the probe reads it.
    fn is_balance(key: &LedgerKey) -> bool {
        format!("{key:?}").contains("Balance")
    }

    /// A new ledger closes, in which somebody changed the user's tokens.
    fn change_balance(ledger: &mut LedgerSnapshot) {
        ledger.sequence_number += 1;
        let now = ledger.sequence_number;
        let balance = ledger.ledger_entries.iter_mut();
        let (_, (entry, _)) = balance
            .into_iter()
            .find(|(key, _)| is_balance(key))
            .unwrap();
        entry.last_modified_ledger_seq = now;
    }

    #[test]
    fn an_entry_that_changes_halfway_starts_the_run_again() {
        let (mut server, tx) = server(u32::MAX);
        let (runs, changed) = (server.runs.clone(), Cell::new(false));
        server.event = Box::new(move |keys, ledger| {
            if keys.iter().any(is_balance) && !changed.replace(true) {
                change_balance(ledger);
            }
        });
        let report = run(server, &tx, 0, &[]).unwrap();
        assert_eq!(report.findings[0].verdict, Verdict::Detached);
        assert_eq!(runs.get(), 2);
    }

    #[test]
    fn a_ledger_that_keeps_changing_is_an_error() {
        let (mut server, tx) = server(u32::MAX);
        let runs = server.runs.clone();
        server.event = Box::new(|keys, ledger| {
            if keys.iter().any(is_balance) {
                change_balance(ledger);
            }
        });
        let error = run(server, &tx, 0, &[]).unwrap_err();
        assert_eq!(error, ReplayError::Changing);
        assert_eq!(runs.get(), RUNS);
        let message = error.to_string();
        assert!(message.contains("the ledger kept changing"), "{message}");
        assert!(message.contains("Trying again may help"), "{message}");
    }

    #[test]
    fn a_new_ledger_without_changes_does_not_start_the_run_again() {
        let (mut server, tx) = server(u32::MAX);
        let runs = server.runs.clone();
        server.event = Box::new(|_, ledger| ledger.sequence_number += 1);
        let report = run(server, &tx, 0, &[]).unwrap();
        assert_eq!(report.findings[0].verdict, Verdict::Detached);
        assert_eq!(runs.get(), 1);
    }

    /// The first run sees a user without tokens, so the call fails in it.
    #[test]
    fn an_entry_that_appears_halfway_starts_a_failed_run_again() {
        let (mut server, tx) = server(u32::MAX);
        let runs = server.runs.clone();
        let entries = &mut server.ledger.get_mut().ledger_entries;
        let position = entries.iter().position(|(key, _)| is_balance(key)).unwrap();
        let balance = Cell::new(Some(entries.remove(position)));
        server.event = Box::new(move |keys, ledger| {
            if keys.iter().any(is_balance) {
                if let Some(balance) = balance.take() {
                    ledger.ledger_entries.push(balance);
                    change_balance(ledger);
                }
            }
        });
        let report = run(server, &tx, 0, &[]).unwrap();
        assert_eq!(report.findings[0].verdict, Verdict::Detached);
        assert_eq!(runs.get(), 2);
    }

    /// Nothing changes after it was read. The entry is newer than the ledger number of the run.
    #[test]
    fn an_entry_that_changes_before_it_is_read_starts_the_run_again() {
        let (mut server, tx) = server(u32::MAX);
        let (runs, changed) = (server.runs.clone(), Cell::new(false));
        server.event = Box::new(move |keys, ledger| {
            if !changed.replace(true) {
                assert!(!keys.iter().any(is_balance), "the balance comes later");
                change_balance(ledger);
            }
        });
        run(server, &tx, 0, &[]).unwrap();
        assert_eq!(runs.get(), 2);
    }

    #[test]
    fn a_delay_does_not_change_the_verdict_when_nothing_expires() {
        let (server, tx) = server(u32::MAX);
        let report = run(server, &tx, 100, &[]).unwrap();
        assert_eq!(report.findings[0].verdict, Verdict::Detached);
    }

    #[test]
    fn a_delay_that_is_too_long_is_an_error_that_names_it() {
        let (server, tx) = server(u32::MAX);
        let error = run(server, &tx, u32::MAX, &[]).unwrap_err();
        assert_eq!(
            error,
            ReplayError::Probe(ProbeError::DelayTooLong(u32::MAX))
        );
        assert!(error.to_string().contains("4294967295 ledgers is too long"));
    }

    #[test]
    fn a_newer_protocol_is_an_error_that_says_what_to_do() {
        let (mut server, tx) = server(u32::MAX);
        let lookups = server.lookups.clone();
        let supported = server.ledger.get_mut().protocol_version;
        server.ledger.get_mut().protocol_version += 1;
        let error = run(server, &tx, 0, &[]).unwrap_err();
        let network = supported + 1;
        assert_eq!(error, ReplayError::Protocol { network, supported });
        assert!(error.to_string().contains("Update strayauth"));
        assert_eq!(lookups.get(), 0, "no ledger entry is needed to know this");
    }

    #[test]
    fn a_smart_wallet_is_an_error_until_its_signature_is_assumed() {
        // Any deployed contract will do: what matters is that something exists at the address.
        let wallet = |env: &Env| env.register(VAULT, (Address::generate(env),));
        let (first, tx) = server_for(u32::MAX, wallet);
        let error = run(first, &tx, 0, &[]).unwrap_err();
        assert!(
            matches!(error, ReplayError::Probe(ProbeError::Unsupported(..))),
            "{error:?}"
        );

        let (second, tx) = server_for(u32::MAX, wallet);
        let soroban_sdk::xdr::ScVal::Address(user) = &tx.call.as_xdr().args[0] else {
            panic!("the first argument is the user")
        };
        let report = run(second, &tx, 0, std::slice::from_ref(user)).unwrap();
        assert_eq!(report.findings[0].verdict, Verdict::Detached);
    }

    #[test]
    fn a_call_that_fails_is_reported_as_such() {
        let (server, mut tx) = server(u32::MAX);
        let mut args = tx.call.as_xdr().clone();
        args.args = vec![].try_into().unwrap();
        tx.call = Call::from(args);
        assert!(matches!(
            run(server, &tx, 0, &[]),
            Err(ReplayError::Probe(ProbeError::CallFailed(_)))
        ));
    }

    #[test]
    fn a_source_that_signs_its_own_transaction_gets_a_note() {
        let (server, mut tx) = server(u32::MAX);
        let report = run(server, &tx, 0, &[]).unwrap();
        tx.source = report.findings[0].entry.authorizer.clone();
        assert!(text(&tx, &report, &[], false).contains("note:"));
    }
}

#[cfg(test)]
mod file_tests {
    use super::{ledger::saved, *};
    use crate::tx::{
        decode,
        tests::{envelope, invoke},
    };
    use soroban_sdk::testutils::Address as _;
    use strayauth::Verdict;

    fn deposit() -> (LedgerSnapshot, ContractTx) {
        let saved = saved(Address::generate);
        let call = saved.deposit.as_xdr().clone();
        let tx = decode(&envelope(1, None, invoke(call, vec![]))).unwrap();
        (saved.ledger, tx)
    }

    #[test]
    fn a_file_finds_the_stray_transfer() {
        let (ledger, tx) = deposit();
        let report = run_on_file(ledger, &tx, 0, &[]).unwrap();
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].verdict, Verdict::Detached);
        assert_eq!(report.findings[0].call_still_works, Some(false));
    }

    #[test]
    fn a_newer_protocol_in_the_file_is_an_error() {
        let (mut ledger, tx) = deposit();
        ledger.protocol_version += 1;
        let error = run_on_file(ledger, &tx, 0, &[]).unwrap_err();
        assert!(matches!(error, ReplayError::Protocol { .. }), "{error}");
    }
}
