//! `strayauth replay` as a CI job uses it: the built program, a server, and the exit code.

#[path = "support/ledger.rs"]
mod ledger;

use ledger::{answer, saved};
use serde_json::{json, Value};
use soroban_sdk::{
    testutils::Address as _,
    xdr::{
        HostFunction, InvokeHostFunctionOp, Limits, Memo, MuxedAccount, Operation, OperationBody,
        Preconditions, SequenceNumber, Transaction, TransactionEnvelope, TransactionExt,
        TransactionV1Envelope, Uint256, VecM, WriteXdr,
    },
    Address,
};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    process::Command,
};
use strayauth::Call;

/// A transaction with this call and no entries, as it is before a simulation.
fn transaction(call: &Call) -> String {
    let operation = Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::InvokeContract(call.as_xdr().clone()),
            auth: VecM::default(),
        }),
    };
    TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: MuxedAccount::Ed25519(Uint256([1; 32])),
            fee: 100,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![operation].try_into().unwrap(),
            ext: TransactionExt::V0,
        },
        signatures: VecM::default(),
    })
    .to_xdr_base64(Limits::none())
    .unwrap()
}

/// Read one HTTP request, and answer its JSON with what `respond` returns.
fn serve_one(stream: TcpStream, respond: &impl Fn(&Value) -> Value) {
    let mut stream = BufReader::new(stream);
    let mut length = 0;
    loop {
        let mut line = String::new();
        stream.read_line(&mut line).unwrap();
        if line.trim().is_empty() {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).unwrap();
    let body = respond(&serde_json::from_slice(&body).unwrap()).to_string();
    let length = body.len();
    write!(
        stream.get_mut(),
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
         Content-Length: {length}\r\nConnection: close\r\n\r\n{body}"
    )
    .unwrap();
}

/// Run `strayauth replay` against a server of its own. Returns the exit code, standard output and
/// standard error.
fn replay(
    call: &Call,
    options: &[&str],
    respond: impl Fn(&Value) -> Value + Send + 'static,
) -> (Option<i32>, String, String) {
    // The system chooses a free port. Whoever connects before the thread is ready waits in the queue.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    // It ends with the test program.
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            serve_one(stream.unwrap(), &respond);
        }
    });
    let output = Command::new(env!("CARGO_BIN_EXE_strayauth"))
        .args(["replay", "--rpc-url", &url, "--tx", &transaction(call)])
        .args(options)
        .output()
        .unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (
        output.status.code(),
        text(output.stdout),
        text(output.stderr),
    )
}

fn result_of(ledger: &strayauth::LedgerSnapshot, request: &Value) -> Value {
    let method = request["method"].as_str().unwrap();
    json!({ "jsonrpc": "2.0", "id": request["id"], "result": answer(ledger, method, &request["params"]) })
}

#[test]
fn a_detached_entry_exits_with_one() {
    let saved = saved(Address::generate);
    let (code, report, errors) = replay(&saved.deposit, &[], move |request| {
        result_of(&saved.ledger, request)
    });
    assert_eq!(code, Some(1), "{report}{errors}");
    assert!(report.contains("  DETACHED "), "{report}");
    assert!(report.contains(".transfer; anyone holding it"), "{report}");
    assert_eq!(errors, "");
}

#[test]
fn an_allowed_entry_exits_with_zero_and_is_still_reported() {
    let saved = saved(Address::generate);
    let allow = ["--allow", "transfer"];
    let (code, report, errors) = replay(&saved.deposit, &allow, move |request| {
        result_of(&saved.ledger, request)
    });
    assert_eq!(code, Some(0), "{report}{errors}");
    assert!(report.contains("  accepted "), "{report}");
    assert!(report.contains(".transfer; anyone holding it"), "{report}");
    assert!(!report.contains("  DETACHED "), "{report}");
    assert_eq!(errors, "");
}

#[test]
fn a_clean_call_exits_with_zero() {
    let saved = saved(Address::generate);
    let (code, report, errors) = replay(&saved.transfer, &[], move |request| {
        result_of(&saved.ledger, request)
    });
    assert_eq!(code, Some(0), "{report}{errors}");
    assert!(report.contains("which is the call itself"), "{report}");
    assert!(!report.contains("DETACHED"), "{report}");
    assert_eq!(errors, "");
}

#[test]
fn full_addresses_are_for_the_text_report_only() {
    let saved = saved(Address::generate);
    let report = |options: &[&str]| {
        let ledger = saved.ledger.clone();
        let (code, report, errors) = replay(&saved.deposit, options, move |request| {
            result_of(&ledger, request)
        });
        assert_eq!((code, errors.as_str()), (Some(1), ""));
        report
    };
    let full = report(&["--full-addresses"]);
    assert!(!full.contains('…'), "{full}");
    let vault = &saved.deposit.as_xdr().contract_address;
    let user = saved.deposit.as_xdr().args[0].clone();
    let soroban_sdk::xdr::ScVal::Address(user) = user else {
        panic!("the first argument is the user")
    };
    let shares = format!("never written: {vault} Shares({user})\n");
    assert!(full.contains(&shares), "{full}");

    assert!(report(&[]).contains('…'));
    for format in ["json", "markdown"] {
        let options = ["--format", format, "--full-addresses"];
        assert_eq!(report(&options), report(&options[..2]));
    }
}

/// Whoever sees this error needs the address for `--assume-signed`.
#[test]
fn full_addresses_are_in_an_error_too() {
    let wallet = |env: &soroban_sdk::Env| env.register(ledger::VAULT, (Address::generate(env),));
    let saved = saved(wallet);
    let soroban_sdk::xdr::ScVal::Address(user) = saved.deposit.as_xdr().args[0].clone() else {
        panic!("the first argument is the user")
    };
    let options = ["--full-addresses"];
    let (code, _, errors) = replay(&saved.deposit, &options, move |request| {
        result_of(&saved.ledger, request)
    });
    assert_eq!(code, Some(2));
    let start = format!("error: cannot sign for {user}: ");
    assert!(errors.starts_with(&start), "{errors}");
}

#[test]
fn github_output_has_an_annotation_until_the_finding_is_allowed() {
    let saved = saved(Address::generate);
    let github = |options: &[&str]| {
        let ledger = saved.ledger.clone();
        let options = [&["--format", "github"], options].concat();
        replay(&saved.deposit, &options, move |request| {
            result_of(&ledger, request)
        })
    };
    let (code, report, errors) = github(&[]);
    assert_eq!((code, errors.as_str()), (Some(1), ""));
    assert_eq!(report.lines().count(), 1, "{report}");
    let start = "::error title=Stray authorization::DETACHED ";
    assert!(report.starts_with(start), "{report}");
    // The details of the finding are in the same annotation.
    assert!(
        report.contains("%0A             never written: "),
        "{report}"
    );

    let allowed = github(&["--allow", "transfer"]);
    assert_eq!(allowed, (Some(0), String::new(), String::new()));
}

#[test]
fn an_error_of_the_server_cannot_give_github_a_command() {
    let saved = saved(Address::generate);
    let options = ["--format", "github"];
    let (code, report, errors) = replay(
        &saved.transfer,
        &options,
        |_| json!({ "error": { "message": "full\n::error::fake ##[error]fake" } }),
    );
    assert_eq!((code, report.as_str()), (Some(2), ""));
    assert_eq!(
        errors,
        "error: RPC: getLatestLedger failed: full ::error::fake ## [error]fake\n"
    );
}

/// The error comes after the run has started. What was found until then is not a result.
#[test]
fn a_server_error_exits_with_two_and_prints_no_report() {
    let saved = saved(Address::generate);
    let (code, report, errors) = replay(&saved.transfer, &[], move |request| {
        match request["method"] == "getLedgerEntries" {
            true => json!({ "error": { "code": -32603, "message": "the disk is full" } }),
            false => result_of(&saved.ledger, request),
        }
    });
    assert_eq!(code, Some(2), "{report}{errors}");
    assert_eq!(report, "");
    assert_eq!(
        errors,
        "error: RPC: getLedgerEntries failed: the disk is full\n"
    );
}

#[test]
fn the_reports_carry_the_arguments_of_a_stray_call() {
    let first = saved(Address::generate);
    let (_, markdown, _) = replay(&first.deposit, &["--format", "markdown"], move |request| {
        result_of(&first.ledger, request)
    });
    assert!(
        markdown.contains("transfer, transfers 100 to "),
        "{markdown}"
    );

    let second = saved(Address::generate);
    let (_, json, _) = replay(&second.deposit, &["--format", "json"], move |request| {
        result_of(&second.ledger, request)
    });
    let report: Value = serde_json::from_str(&json).unwrap();
    let args = report["findings"][0]["root"]["args"].as_array().unwrap();
    assert_eq!(args.len(), 3, "{json}");
    use soroban_sdk::xdr::{ReadXdr, ScVal};
    let amount = ScVal::from_xdr_base64(args[2].as_str().unwrap(), Limits::none()).unwrap();
    assert_eq!(
        amount,
        ScVal::I128(soroban_sdk::xdr::Int128Parts { hi: 0, lo: 100 })
    );
}
