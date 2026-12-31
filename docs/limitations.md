# Limitations

What a clean result does and does not tell you.

**One call at a time.** A probe examines the call you describe, with the arguments and ledger you set
up. Other functions, other arguments and other states need their own probes.

**Only detached entries.** These are different faults, and this tool does not look for them:

- a function that forgets to check authorization at all;
- `require_auth_for_args` that leaves out an argument that matters;
- an entry that is replayed twice, which the host already prevents with nonces;
- a smart wallet whose `__check_auth` accepts too much.

**Source accounts.** When the user is also the account that submits the transaction, wallets
normally use source-account credentials. Those cannot be taken out of the transaction, and nothing is
exposed. Findings apply when someone else submits: a relayer, a sponsor, or another party to the same
transaction. The tool assumes that case unless you name the submitter with `Probe::submitted_by`.

**Contract authorizers.** When a deployed contract signs, such as a smart wallet, the library cannot
make its signature on its own. The probe ends in an error until you either supply a signing function
with `Probe::signed_by` (which keeps the deployed wallet and runs its own `__check_auth` during
confirmation and every replay) or say `assume_signed_by` (which replaces the wallet with one that
approves everything, so the wallet's own rules are not tested). The command line only supports
`--assume-signed`.

**Contract creations.** Entries that authorize creating a contract are reported and not replayed.

**Order.** A stray entry is tried alone. When it is refused, it is tried after the stray entries recorded
before it: every combination of them, the shortest first, each in every order. This stops after 64 replays
for one entry, or what `max_orders` says, and the entry is then reported as not checked. Entries recorded
after it are never tried first.

**Live state over RPC.** Entries are read in several requests, and the network can change them in between. After a
replay the tool reads all that it used again. If one has changed, it throws the result away and starts over, three
runs in total. After that it ends with exit code 2 and says that the ledger kept changing. A contract that
changes in almost every ledger may need several tries, or cannot be checked this way. A new ledger that
changes none of these entries does not matter.

**Test host and network.** Replays use the SDK's test host. Four contracts written for this repository
were compared with testnet on 2026-12-24, and contracts from three other projects on 2026-12-30. In the
second run testnet did what strayauth predicted for three of five entries; the other two are under
"Arguments chosen by the contract". See the [testnet record](deployments/testnet.md) and the
[record for other people's contracts](deployments/others.md).

**Changed arguments.** A stray entry says nothing about the outer call, so its submitter can also
keep the outer call and change its arguments. A probe reports the stray entry, and does not try other
arguments. `crates/strayauth/tests/plan.rs` shows a payment schedule changed this way.

**Arguments chosen by the contract.** With `require_auth_for_args`, an entry holds the values that the
contract chose to authorize, and not the arguments of the call. A stray entry is replayed with the
values in the entry, so such a call usually cannot even start. The verdict is then `Refused` for that
reason, and not because the contract refused the entry. In soroban-examples' `atomic_swap`, strayauth
says `refused` for both users' entries, and on testnet the swap goes through without `multi_swap`
when both entries are submitted with the real arguments. Read `Refused` on such an entry as unknown.

**Resource limits.** A probe allows each call slightly more instructions than the network does, and
ignores the network's other limits. Your ordinary tests check those. A replay that uses up its budget
is `Skipped`.

**No audit.** Nobody outside the project has reviewed this code.
