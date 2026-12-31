//! `strayauth replay --allow`, against a server on this machine.

use serde_json::{json, Value};
use soroban_sdk::{
    testutils::Address as _,
    token::StellarAssetClient,
    xdr::{
        HostFunction, InvokeHostFunctionOp, LedgerKey, Limits, Memo, MuxedAccount, Operation,
        OperationBody, Preconditions, ReadXdr, SequenceNumber, Transaction, TransactionEnvelope,
        TransactionExt, TransactionV1Envelope, Uint256, VecM, WriteXdr,
    },
    Address, Env, IntoVal,
};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    process::Command,
};
use strayauth::{Call, LedgerSnapshot};

/// Its `deposit` leaves the token's `transfer` detached.
const VAULT: &[u8] = include_bytes!("fixtures/vault_loose.wasm");

/// A ledger with the vault, and a transaction that calls `deposit`.
fn deposit() -> (LedgerSnapshot, String) {
    let env = Env::default();
    env.mock_all_auths();
    let user = Address::generate(&env);
    let token = env
        .register_stellar_asset_contract_v2(Address::generate(&env))
        .address();
    StellarAssetClient::new(&env, &token).mint(&user, &1_000);
    let vault = env.register(VAULT, (token,));
    let call = Call::new(&env, &vault, "deposit", (&user, 100_i128).into_val(&env)).unwrap();
    let operation = Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::InvokeContract(call.as_xdr().clone()),
            auth: VecM::default(),
        }),
    };
    let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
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
    });
    let tx = envelope.to_xdr_base64(Limits::none()).unwrap();
    (env.to_ledger_snapshot(), tx)
}

fn result(ledger: &LedgerSnapshot, request: &Value) -> Value {
    match request["method"].as_str().unwrap() {
        "getLatestLedger" => json!({
            "protocolVersion": ledger.protocol_version,
            "sequence": ledger.sequence_number,
            "closeTime": "0"
        }),
        "getNetwork" => json!({ "passphrase": "a test network" }),
        "getLedgerEntries" => {
            let asked = request["params"]["keys"].as_array().unwrap().iter();
            let keys: Vec<LedgerKey> = asked
                .map(|key| LedgerKey::from_xdr_base64(key.as_str().unwrap(), Limits::none()))
                .collect::<Result<_, _>>()
                .unwrap();
            let entries = ledger.ledger_entries.iter();
            let found = entries.filter(|(key, _)| keys.contains(key));
            let entry = |(key, (entry, live)): &(Box<LedgerKey>, (Box<_>, Option<u32>))| {
                let entry: &soroban_sdk::xdr::LedgerEntry = entry;
                json!({
                    "key": key.to_xdr_base64(Limits::none()).unwrap(),
                    "xdr": entry.data.to_xdr_base64(Limits::none()).unwrap(),
                    "lastModifiedLedgerSeq": entry.last_modified_ledger_seq,
                    "liveUntilLedgerSeq": live
                })
            };
            json!({ "entries": found.map(entry).collect::<Vec<_>>() })
        }
        other => panic!("unexpected method {other}"),
    }
}

fn answer(ledger: &LedgerSnapshot, stream: TcpStream) {
    let mut reader = BufReader::new(stream);
    let mut length = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        if line.trim().is_empty() {
            break;
        }
        if let Some(value) = line.to_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    let request = serde_json::from_slice(&body).unwrap();
    let body = json!({ "result": result(ledger, &request) }).to_string();
    let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close";
    let length = body.len();
    write!(
        reader.get_mut(),
        "{head}\r\nContent-Length: {length}\r\n\r\n{body}"
    )
    .unwrap();
}

/// Serve the ledger until the test program ends.
fn serve(ledger: LedgerSnapshot) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            answer(&ledger, stream.unwrap());
        }
    });
    url
}

#[test]
fn a_name_that_matches_nothing_gets_a_warning_and_changes_nothing_else() {
    let (ledger, tx) = deposit();
    let url = serve(ledger);
    let replay = |format: &str, allow: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_strayauth"));
        command.args(["--format", format, "replay", "--rpc-url", &url, "--tx", &tx]);
        for name in allow {
            command.args(["--allow", name]);
        }
        let output = command.output().unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap();
        (
            output.status.code(),
            text(output.stdout),
            text(output.stderr),
        )
    };
    let warning = |name: &str| format!("warning: --allow {name} matched no detached part\n");

    for format in ["text", "json", "markdown"] {
        let (_, report, errors) = replay(format, &[]);
        assert!(report.contains("transfer"), "{report}");
        assert_eq!(errors, "");
        // A name that does its job marks the finding as accepted without hiding it.
        let (code, accepted, errors) = replay(format, &["transfer"]);
        assert_eq!((code, errors.as_str()), (Some(0), ""));
        assert!(accepted.contains("transfer"), "{accepted}");
        assert_ne!(accepted, report, "{format} should mark accepted findings");
        // A typing mistake accepts nothing and leaves the report unchanged.
        let typo = replay(format, &["tranfer"]);
        assert_eq!(typo, (Some(1), report.clone(), warning("tranfer")));
        // Only the name without a match is mentioned, and it is mentioned once. `deposit` is the call
        // itself, which is never detached.
        let mixed = replay(format, &["deposit", "transfer", "deposit"]);
        assert_eq!(mixed, (Some(0), accepted, warning("deposit")));
    }

    // Check the exact accepted markers in each format.
    let (_, text, _) = replay("text", &["transfer"]);
    assert!(text.contains("  accepted "), "{text}");
    assert!(!text.contains("  DETACHED "), "{text}");

    let (_, json_text, _) = replay("json", &["transfer"]);
    let json: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(json["findings"][0]["verdict"], "detached");
    assert_eq!(json["findings"][0]["accepted"], true);

    let (_, md, _) = replay("markdown", &["transfer"]);
    let row = md.lines().last().unwrap();
    assert!(row.starts_with("| ✅ | "), "{row}");
    assert!(row.contains("goes through, accepted"), "{row}");
}
