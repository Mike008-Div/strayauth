//! What a probe found.

use crate::{
    enforce::Unsupported,
    probe::shown,
    state::{value, whole_number, Difference},
    Call, Entry,
};
use soroban_sdk::xdr::ScVal;

/// The most characters that one argument takes in a report. Longer values are cut.
const LONGEST: usize = 24;

/// What happened when one entry was submitted without the call it was signed for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The entry starts at the user's own call. There is nothing smaller to submit.
    Tied,
    /// The entry is stray, but its authorizer submits the transaction, so its signature cannot be
    /// taken out. See [`Probe::submitted_by`](crate::Probe::submitted_by).
    Covered,
    /// The inner call was refused, for the reason given.
    Refused(String),
    /// The inner call went through alone and every invariant still held.
    Detached,
    /// The inner call went through alone and broke the named invariants.
    Broken(std::vec::Vec<String>),
    /// The entry could not be replayed, or what the replay did could not be read.
    Skipped(Skip),
}

/// Why an entry has no result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Skip {
    /// The entry authorizes a contract creation.
    Creation,
    /// The authorizer cannot be given a test signature.
    Authorizer(Unsupported),
    /// The inner call used more instructions or memory than a probe allows.
    Exhausted,
    /// The inner call went through, and then the code of this invariant or watched number panicked.
    /// Nobody knows what the replay did to it.
    Panicked(String),
    /// The entry was refused alone, and this many orders of the stray entries before it were tried
    /// without trying them all. See [`Probe::max_orders`](crate::Probe::max_orders).
    TooManyOrders(usize),
}

impl std::fmt::Display for Skip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Creation => f.write_str("the entry authorizes a contract creation"),
            Self::Authorizer(why) => why.fmt(f),
            Self::Exhausted => f.write_str("the inner call ran out of its budget"),
            Self::Panicked(name) => write!(
                f,
                "the code of the invariant or watched number `{name}` panicked after the replay"
            ),
            Self::TooManyOrders(tried) => write!(
                f,
                "refused alone, and still refused after {tried} orders of the earlier stray entries, \
                 the limit. Others were not tried; raise it with `max_orders`"
            ),
        }
    }
}

/// One watched number at three moments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Watched {
    /// The name given to [`Probe::watch`](crate::Probe::watch).
    pub name: String,
    /// Before anything happened.
    pub before: i128,
    /// After the call the user meant to make.
    pub intended: i128,
    /// After the inner call was submitted alone.
    pub detached: i128,
}

/// The result for one authorization entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// The entry that was examined.
    pub entry: Entry,
    /// What happened to it.
    pub verdict: Verdict,
    /// Positions of earlier stray entries that had to be submitted first, such as an approval
    /// before a spend. Empty when the inner call goes through entirely alone.
    pub after: std::vec::Vec<usize>,
    /// Watched numbers. Empty unless the inner call went through.
    pub watched: std::vec::Vec<Watched>,
    /// Ledger entries that end up differently from the whole call. Empty unless the inner call
    /// went through.
    pub differences: std::vec::Vec<Difference>,
    /// Whether the user's own call still worked afterwards, with the same signatures.
    /// `None` when the inner call did not go through.
    pub call_still_works: Option<bool>,
}

/// Everything a probe learned about one call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The call the user meant to make.
    pub call: Call,
    /// One finding for each authorization entry, in the order the host recorded them.
    pub findings: std::vec::Vec<Finding>,
}

impl Report {
    /// Findings whose entry went through alone, whether or not an invariant broke.
    pub fn detached(&self) -> impl Iterator<Item = &Finding> {
        self.findings
            .iter()
            .filter(|f| matches!(f.verdict, Verdict::Detached | Verdict::Broken(_)))
    }

    /// Findings that broke an invariant.
    pub fn broken(&self) -> impl Iterator<Item = &Finding> {
        self.findings
            .iter()
            .filter(|f| matches!(f.verdict, Verdict::Broken(_)))
    }

    /// Findings that were not checked.
    pub fn skipped(&self) -> impl Iterator<Item = &Finding> {
        self.findings
            .iter()
            .filter(|f| matches!(f.verdict, Verdict::Skipped(_)))
    }
}

impl Report {
    /// Fail the test if any part of the call can be submitted alone, harmful or not.
    ///
    /// Also fails when an entry could not be replayed: "not checked" is not "safe".
    #[track_caller]
    pub fn assert_no_stray_auth(&self) {
        let bad = self.detached().count() + self.skipped().count();
        assert!(
            bad == 0,
            "{bad} authorization(s) not shown to be tied to the call\n{self}"
        );
    }

    /// Like [`assert_no_stray_auth`](Self::assert_no_stray_auth), except that entries starting
    /// at one of these functions may be stray. Use it to record a decision, such as a batch whose
    /// parts are meant to work alone. A broken invariant still fails.
    #[track_caller]
    pub fn assert_no_stray_auth_except(&self, functions: &[&str]) {
        let bad = self.unexpected(functions).count() + self.skipped().count();
        assert!(
            bad == 0,
            "{bad} authorization(s) not shown to be tied to the call\n{}",
            self.display_allowing(functions)
        );
    }

    /// Detached findings, leaving out unbroken ones that start at one of these functions.
    pub fn unexpected<'r>(
        &'r self,
        functions: &'r [&'r str],
    ) -> impl Iterator<Item = &'r Finding> + 'r {
        self.detached()
            .filter(move |finding| !finding.is_accepted(functions))
    }

    /// Formats this report as text, marking unbroken detached findings that start at one of
    /// `functions` as accepted instead of detached.
    pub fn display_allowing<'a>(&'a self, functions: &'a [&'a str]) -> impl std::fmt::Display + 'a {
        struct Allowed<'a>(&'a Report, &'a [&'a str]);
        impl std::fmt::Display for Allowed<'_> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.0.fmt_with(f, self.1)
            }
        }
        Allowed(self, functions)
    }

    fn fmt_with(&self, f: &mut std::fmt::Formatter<'_>, allowed: &[&str]) -> std::fmt::Result {
        let contract = shown(&self.call.as_xdr().contract_address, f.alternate());
        writeln!(f, "call {contract}.{}", self.call.function())?;
        if self.findings.is_empty() {
            writeln!(f, "  needs no signed authorization")?;
        }
        for finding in &self.findings {
            finding.fmt_with(f, finding.is_accepted(allowed))?;
        }
        Ok(())
    }

    /// Fail the test if a detached call breaks an invariant. Harmless detached calls pass.
    ///
    /// Also fails when an entry could not be replayed. Without any
    /// [`invariant`](crate::Probe::invariant) this can only fail for that reason.
    #[track_caller]
    pub fn assert_unbroken(&self) {
        let bad = self.broken().count() + self.skipped().count();
        assert!(
            bad == 0,
            "{bad} authorization(s) break an invariant or were not checked\n{self}"
        );
    }
}

/// `{}` shortens addresses, and `{:#}` prints them in full.
impl std::fmt::Display for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.fmt_with(f, &[])
    }
}

/// `{}` shortens addresses, and `{:#}` prints them in full.
impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.fmt_with(f, false)
    }
}

impl Finding {
    fn fmt_with(&self, f: &mut std::fmt::Formatter<'_>, accepted: bool) -> std::fmt::Result {
        let who = shown(&self.entry.authorizer, f.alternate());
        let root = self.root(f.alternate());
        match &self.verdict {
            Verdict::Tied => {
                writeln!(f, "  ok       {who} signs {root}, which is the call itself")?
            }
            Verdict::Covered => writeln!(
                f,
                "  ok       {who} signs {root}, and submits the transaction themselves"
            )?,
            Verdict::Refused(why) => writeln!(
                f,
                "  ok       {who} signs {root}; submitted alone it is refused: {why}"
            )?,
            Verdict::Detached if accepted => writeln!(
                f,
                "  accepted {who} signs {root}; anyone holding it can submit it alone"
            )?,
            Verdict::Detached => writeln!(
                f,
                "  DETACHED {who} signs {root}; anyone holding it can submit it alone"
            )?,
            Verdict::Broken(names) => {
                writeln!(
                    f,
                    "  BROKEN   {who} signs {root}; submitted alone it breaks:"
                )?;
                for name in names {
                    writeln!(f, "             {name}")?;
                }
            }
            Verdict::Skipped(why) => writeln!(f, "  SKIPPED  {who} signs {root}: {why}")?,
        }
        // Under the user's own call they add nothing: the user chose them.
        if self.verdict != Verdict::Tied {
            if let Some(arguments) = self.arguments_shown(f.alternate()) {
                writeln!(f, "             {arguments}")?;
            }
        }
        if !self.after.is_empty() {
            let count = self.after.len();
            writeln!(
                f,
                "             after {count} earlier stray entr{} went first",
                if count == 1 { "y" } else { "ies" }
            )?;
        }
        for w in &self.watched {
            writeln!(
                f,
                "             {}: {} before, {} as intended, {} after the replay",
                w.name, w.before, w.intended, w.detached
            )?;
        }
        for difference in &self.differences {
            f.write_str("             ")?;
            std::fmt::Display::fmt(difference, f)?;
            writeln!(f)?;
            if let Some(numbers) = &difference.numbers {
                writeln!(f, "               {numbers}")?;
            }
        }
        if self.call_still_works == Some(false) {
            writeln!(
                f,
                "             the call the user signed for no longer works"
            )?;
        }
        Ok(())
    }
}

impl Finding {
    /// Whether this finding is accepted by `functions`: it went through alone without breaking an
    /// invariant, and starts at one of these functions.
    pub fn is_accepted(&self, functions: &[&str]) -> bool {
        matches!(self.verdict, Verdict::Detached)
            && self
                .entry
                .root()
                .is_some_and(|root| functions.contains(&root.function().as_str()))
    }

    /// The watched number with this name, or `None` if nothing by that name was watched or the inner
    /// call did not go through. Tests that watch several numbers no longer depend on their order.
    /// With two numbers of the same name, the first one is returned.
    ///
    /// ```
    /// fn shares_after_the_replay(finding: &strayauth::Finding) -> Option<i128> {
    ///     finding.watched_number("user shares").map(|watched| watched.detached)
    /// }
    /// ```
    pub fn watched_number(&self, name: &str) -> Option<&Watched> {
        self.watched.iter().find(|watched| watched.name == name)
    }

    /// The function the entry starts at, with the contract shortened.
    pub fn root_label(&self) -> String {
        self.root(false)
    }

    fn root(&self, in_full: bool) -> String {
        match self.entry.root() {
            Some(call) => format!(
                "{}.{}",
                shown(&call.as_xdr().contract_address, in_full),
                call.function()
            ),
            None => "contract creation".to_string(),
        }
    }

    /// The arguments of the call where the entry starts, as the text report prints them, such as
    /// `with CAAA…D2KM, 7`. `None` for a contract creation.
    ///
    /// Addresses are shortened, and a value longer than 24 characters is cut. A transfer is the
    /// exception: its amount and its recipient decide how bad a finding is, so they are printed whole,
    /// as `transfers 100 to CAAA…` with the whole address.
    pub fn arguments(&self) -> Option<String> {
        self.arguments_shown(false)
    }

    fn arguments_shown(&self, in_full: bool) -> Option<String> {
        let root = self.entry.root()?;
        let args = root.as_xdr().args.as_slice();
        if let Some(transfer) = transfer(&root.function(), args) {
            return Some(transfer);
        }
        Some(match args {
            [] => "with no arguments".to_string(),
            _ => format!(
                "with {}",
                args.iter()
                    .map(|arg| argument(arg, in_full))
                    .collect::<std::vec::Vec<_>>()
                    .join(", ")
            ),
        })
    }
}

/// `transfer(from, to, amount)` of the token interface, with nothing shortened or cut.
fn transfer(function: &str, args: &[ScVal]) -> Option<String> {
    match (function, args) {
        ("transfer", [ScVal::Address(_), ScVal::Address(to), amount]) => {
            Some(format!("transfers {} to {to}", whole_number(amount)?))
        }
        _ => None,
    }
}

/// One argument: a number in full, bytes in hexadecimal, anything else like a storage key. It is cut when it
/// is long, unless that would cut an address that has to be in full.
fn argument(v: &ScVal, in_full: bool) -> String {
    if in_full && value(v, true) != value(v, false) {
        return value(v, true);
    }
    let text = match v {
        ScVal::Bytes(bytes) => {
            let hex: String = bytes.0.iter().map(|byte| format!("{byte:02x}")).collect();
            format!("0x{hex}")
        }
        _ => whole_number(v).unwrap_or_else(|| value(v, false)),
    };
    cut(&text)
}

/// At most [`LONGEST`] characters, the last of them `…` when something was left out.
fn cut(text: &str) -> String {
    if text.chars().count() <= LONGEST {
        return text.to_string();
    }
    let mut out: String = text.chars().take(LONGEST - 1).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::xdr::{ContractId, Hash, Int128Parts, ScAddress, ScBytes, ScString};

    fn contract(byte: u8) -> ScVal {
        ScVal::Address(ScAddress::Contract(ContractId(Hash([byte; 32]))))
    }

    fn amount(n: u64) -> ScVal {
        ScVal::I128(Int128Parts { hi: 0, lo: n })
    }

    #[test]
    fn short_values_are_kept_and_long_ones_cut() {
        assert_eq!(cut("transfer"), "transfer");
        let long = "x".repeat(40);
        let cut_off = cut(&long);
        assert_eq!(cut_off.chars().count(), LONGEST);
        assert!(cut_off.ends_with('…'));
        assert_eq!(cut(&"y".repeat(LONGEST)), "y".repeat(LONGEST));
    }

    #[test]
    fn numbers_bytes_and_strings_read_as_written() {
        assert_eq!(argument(&amount(100), false), "100");
        assert_eq!(
            argument(
                &ScVal::Bytes(ScBytes(vec![0xab, 0x01].try_into().unwrap())),
                false
            ),
            "0xab01"
        );
        let text = ScVal::String(ScString(
            "a very long note that goes on".try_into().unwrap(),
        ));
        assert_eq!(argument(&text, false).chars().count(), LONGEST);
        assert!(argument(&contract(0), false).contains('…'));
        // An address is longer than the limit, and in full it is not cut.
        assert_eq!(argument(&contract(0), true).len(), 56);
    }

    #[test]
    fn a_transfer_names_its_amount_and_whole_recipient() {
        let to = ScAddress::Contract(ContractId(Hash([7; 32]))).to_string();
        let args = [contract(1), contract(7), amount(1_000_000_000_000)];
        assert_eq!(
            transfer("transfer", &args),
            Some(format!("transfers 1000000000000 to {to}"))
        );
        assert_eq!(to.len(), 56);
    }

    #[test]
    fn other_calls_are_not_read_as_transfers() {
        assert_eq!(
            transfer("deposit", &[contract(1), contract(2), amount(5)]),
            None
        );
        assert_eq!(transfer("transfer", &[contract(1), amount(5)]), None);
        assert_eq!(
            transfer("transfer", &[contract(1), contract(2), contract(3)]),
            None
        );
    }

    #[test]
    fn accepted_marks_only_unbroken_detached_findings() {
        use soroban_sdk::xdr::{
            InvokeContractArgs, ScSymbol, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
            VecM,
        };
        let make = |function: &str, verdict: Verdict| Finding {
            entry: Entry {
                authorizer: ScAddress::Contract(ContractId(Hash([1; 32]))),
                invocation: SorobanAuthorizedInvocation {
                    function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                        contract_address: ScAddress::Contract(ContractId(Hash([2; 32]))),
                        function_name: ScSymbol(function.try_into().unwrap()),
                        args: VecM::default(),
                    }),
                    sub_invocations: VecM::default(),
                },
            },
            verdict,
            after: vec![],
            watched: vec![],
            differences: vec![],
            call_still_works: None,
        };
        let report = Report {
            call: Call::from(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([2; 32]))),
                function_name: ScSymbol("deposit".try_into().unwrap()),
                args: VecM::default(),
            }),
            findings: vec![
                make("transfer", Verdict::Detached),
                make("transfer", Verdict::Broken(vec!["backed".to_string()])),
                make("approve", Verdict::Detached),
                make("deposit", Verdict::Tied),
            ],
        };
        assert!(report.findings[0].is_accepted(&["transfer"]));
        assert!(!report.findings[0].is_accepted(&[]));
        assert!(!report.findings[1].is_accepted(&["transfer"]));
        assert!(!report.findings[2].is_accepted(&["transfer"]));
        assert!(!report.findings[3].is_accepted(&["deposit"]));

        let text = report.display_allowing(&["transfer"]).to_string();
        assert!(text.contains("  accepted "), "{text}");
        assert!(text.contains("  BROKEN   "), "{text}");
        assert!(text.contains("  DETACHED "), "{text}");
        assert_eq!(report.display_allowing(&[]).to_string(), report.to_string());
    }
}
