//! Machine-readable reports. The format is described in docs/reference/json.md.

use crate::{entries::Attached, tx::ContractTx};
use serde_json::{json, Value};
use soroban_sdk::xdr::{Limits, ScAddress, WriteXdr};
use strayauth::{Call, Difference, Finding, Kind, Report, Tie, Verdict};

/// Raised when a field is removed or changes meaning. Adding a field does not raise it.
const VERSION: u32 = 1;

fn address(address: &ScAddress) -> String {
    address.to_string()
}

fn call(call: &Call) -> Value {
    let args = call.as_xdr().args.iter().map(|arg| {
        arg.to_xdr_base64(Limits::none())
            .expect("a value read from XDR can be written again")
    });
    json!({
        "contract": address(&call.as_xdr().contract_address),
        "function": call.function(),
        "args": args.collect::<Vec<_>>(),
    })
}

/// The report of `strayauth replay`.
pub fn replay(tx: &ContractTx, report: &Report, allow: &[&str]) -> Value {
    json!({
        "version": VERSION,
        "call": call(&report.call),
        "source": address(&tx.source),
        "findings": report
            .findings
            .iter()
            .map(|f| finding(f, allow))
            .collect::<Vec<_>>(),
    })
}

fn finding(finding: &Finding, allow: &[&str]) -> Value {
    let (verdict, reason) = match &finding.verdict {
        Verdict::Tied => ("tied", None),
        Verdict::Covered => ("covered", None),
        Verdict::Refused(why) => ("refused", Some(why.clone())),
        Verdict::Detached => ("detached", None),
        Verdict::Broken(names) => ("broken", Some(names.join(", "))),
        Verdict::Skipped(why) => ("skipped", Some(why.to_string())),
    };
    json!({
        "authorizer": address(&finding.entry.authorizer),
        "root": finding.entry.root().as_ref().map(call),
        "verdict": verdict,
        "accepted": finding.is_accepted(allow),
        "reason": reason,
        "after": finding.after,
        "differences": finding.differences.iter().map(difference).collect::<Vec<_>>(),
        "callStillWorks": finding.call_still_works,
    })
}

/// Numbers are strings, because they can be larger than a JavaScript number holds exactly.
fn difference(difference: &Difference) -> Value {
    let kind = match difference.kind {
        Kind::Missing => "missing",
        Kind::Extra => "extra",
        Kind::Changed => "changed",
    };
    let numbers = difference.numbers.as_ref();
    json!({
        "kind": kind,
        "entry": difference.entry(),
        "before": numbers.and_then(|n| n.before.as_ref()),
        "intended": numbers.and_then(|n| n.intended.as_ref()),
        "detached": numbers.and_then(|n| n.detached.as_ref()),
    })
}

/// The report of `strayauth entries`.
pub fn entries(tx: &ContractTx, attached: &[Attached]) -> Value {
    let entry = |entry: &Attached| {
        json!({
            "authorizer": address(&entry.authorizer),
            "root": entry.root.as_ref().map(call),
            "expires": entry.expires,
            "coveredBySource": entry.by_source,
            "tie": match entry.tie {
                Tie::Tied => "tied",
                Tie::Stray => "stray",
                Tie::Creation => "creation",
            },
            "exposed": entry.is_exposed(),
        })
    };
    json!({
        "version": VERSION,
        "call": call(&tx.call),
        "source": address(&tx.source),
        "entries": attached.iter().map(entry).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx::{
        decode,
        tests::{args, envelope, invoke},
    };
    use soroban_sdk::xdr::{
        Hash, LedgerKey, LedgerKeyContractCode, SorobanAuthorizedFunction,
        SorobanAuthorizedInvocation, VecM,
    };
    use std::collections::BTreeSet;
    use strayauth::{Entry, Numbers, Skip};

    fn fields(numbers: Option<Numbers>) -> [Value; 3] {
        let key = LedgerKey::ContractCode(LedgerKeyContractCode {
            hash: Hash([0; 32]),
        });
        let kind = Kind::Changed;
        let json = difference(&Difference { key, kind, numbers });
        ["before", "intended", "detached"].map(|name| json.get(name).unwrap().clone())
    }

    const PAGE: &str = include_str!("../../../docs/reference/json.md");

    /// The part of the page about this command.
    fn section(command: &str) -> String {
        // Git may check files out with Windows line endings.
        let page = PAGE.replace("\r\n", "\n");
        let (_, after) = page.split_once(&format!("\n## `{command}`\n")).unwrap();
        after.split("\n## ").next().unwrap().to_string()
    }

    /// Every field with the ones around it, such as `findings.root.contract`.
    fn names(value: &Value) -> BTreeSet<String> {
        match value {
            Value::Object(fields) => fields
                .iter()
                .flat_map(|(name, value)| {
                    let inner = names(value).into_iter();
                    let inner = inner.map(move |inner| format!("{name}.{inner}"));
                    inner.chain([name.clone()])
                })
                .collect(),
            Value::Array(items) => items.iter().flat_map(names).collect(),
            _ => BTreeSet::new(),
        }
    }

    /// The names in the first column of the tables, and the list in the report that each table is about.
    fn listed(section: &str, list: &str) -> BTreeSet<String> {
        let mut around = list.to_string();
        let mut names = BTreeSet::new();
        for line in section.lines() {
            if let Some(inner) = line.strip_prefix("Inside `") {
                around = format!("{list}.{}", inner.split('`').next().unwrap());
            }
            if let Some(row) = line.strip_prefix("| `") {
                names.insert(format!("{around}.{}", row.split('`').next().unwrap()));
            }
        }
        names
    }

    /// Fails when a field is only in the program's report or only on the page.
    fn page_agrees(command: &str, list: &str, report: &Value) {
        let section = section(command);
        let (_, example) = section.split_once("```json\n").unwrap();
        let (example, _) = example.split_once("```").unwrap();
        let example = names(&serde_json::from_str(example).unwrap());
        let real = names(report);
        let undocumented: Vec<_> = real.difference(&example).collect();
        assert!(
            undocumented.is_empty(),
            "docs/reference/json.md: the example for `{command}` lacks {undocumented:?}"
        );
        let shown = listed(&section, list);
        let gone: Vec<_> = example
            .union(&shown)
            .filter(|f| !real.contains(*f))
            .collect();
        assert!(
            gone.is_empty(),
            "docs/reference/json.md: `{command}` does not print {gone:?}"
        );
        // The first table leaves out what needs no explanation. The one about differences is complete.
        let inside = format!("{list}.differences.");
        let unexplained: Vec<_> = real
            .iter()
            .filter(|field| field.starts_with(&inside) && !shown.contains(*field))
            .collect();
        assert!(
            unexplained.is_empty(),
            "docs/reference/json.md: no table explains {unexplained:?}"
        );
    }

    fn transaction() -> ContractTx {
        decode(&envelope(1, None, invoke(args(9, "deposit"), vec![]))).unwrap()
    }

    /// Between them, these three have a value in every field.
    #[test]
    fn the_page_has_the_fields_of_a_replay() {
        let key = LedgerKey::ContractCode(LedgerKeyContractCode {
            hash: Hash([0; 32]),
        });
        let changed = Difference {
            key,
            kind: Kind::Changed,
            numbers: None,
        };
        let finding = |verdict, differences| Finding {
            entry: Entry {
                authorizer: args(5, "x").contract_address,
                invocation: SorobanAuthorizedInvocation {
                    function: SorobanAuthorizedFunction::ContractFn(args(9, "transfer")),
                    sub_invocations: VecM::default(),
                },
            },
            verdict,
            after: vec![],
            watched: vec![],
            differences,
            call_still_works: Some(true),
        };
        let tx = transaction();
        let report = Report {
            call: tx.call.clone(),
            findings: vec![
                finding(Verdict::Detached, vec![changed]),
                finding(Verdict::Broken(vec!["backed".to_string()]), vec![]),
                finding(Verdict::Skipped(Skip::Exhausted), vec![]),
            ],
        };
        page_agrees("replay", "findings", &replay(&tx, &report, &[]));
    }

    #[test]
    fn the_page_has_the_fields_of_entries() {
        let attached = Attached {
            authorizer: args(5, "x").contract_address,
            by_source: false,
            tie: Tie::Stray,
            root: Some(Call::from(args(9, "transfer"))),
            expires: Some(1),
        };
        page_agrees("entries", "entries", &entries(&transaction(), &[attached]));
    }

    #[test]
    fn numbers_are_strings_and_null_means_no_entry() {
        // One more than the largest whole number that JavaScript counts to without gaps.
        let large = "9007199254740993";
        let numbers = Numbers {
            before: None,
            intended: Some(large.to_string()),
            detached: Some("0".to_string()),
        };
        assert_eq!(
            fields(Some(numbers)),
            [Value::Null, json!(large), json!("0")]
        );
    }

    #[test]
    fn all_three_are_null_for_other_values() {
        assert_eq!(fields(None), [Value::Null, Value::Null, Value::Null]);
    }

    #[test]
    fn accepted_is_true_only_for_allowed_unbroken_detached_findings() {
        use crate::tx::tests::args;
        use soroban_sdk::xdr::{SorobanAuthorizedFunction, SorobanAuthorizedInvocation, VecM};
        use strayauth::Entry;

        let make = |function: &str, verdict: Verdict| Finding {
            entry: Entry {
                authorizer: args(5, "x").contract_address,
                invocation: SorobanAuthorizedInvocation {
                    function: SorobanAuthorizedFunction::ContractFn(args(9, function)),
                    sub_invocations: VecM::default(),
                },
            },
            verdict,
            after: vec![],
            watched: vec![],
            differences: vec![],
            call_still_works: None,
        };
        let tx = ContractTx {
            call: Call::from(args(9, "deposit")),
            source: args(1, "src").contract_address,
            auth: vec![],
        };
        let report = Report {
            call: tx.call.clone(),
            findings: vec![
                make("transfer", Verdict::Detached),
                make("transfer", Verdict::Broken(vec!["backed".to_string()])),
                make("approve", Verdict::Detached),
            ],
        };
        let out = replay(&tx, &report, &["transfer"]);
        assert_eq!(out["findings"][0]["verdict"], "detached");
        assert_eq!(out["findings"][0]["accepted"], true);
        assert_eq!(out["findings"][1]["verdict"], "broken");
        assert_eq!(out["findings"][1]["accepted"], false);
        assert_eq!(out["findings"][2]["verdict"], "detached");
        assert_eq!(out["findings"][2]["accepted"], false);
    }
}
