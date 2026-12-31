# JSON format

Printed by `--format json`. `version` is raised when a field is removed or changes meaning. New fields
can appear without a new version, so ignore fields you do not know.

## `replay`

```json
{
  "version": 1,
  "call": { "contract": "CB4I…", "function": "deposit", "args": ["AAAAEgAAAAAAAAAA…", "AAAACgAAAAAAAAAA…"] },
  "source": "GBTC…",
  "findings": [
    {
      "authorizer": "GDDL…",
      "root": {
        "contract": "CDLZ…",
        "function": "transfer",
        "args": ["AAAAEgAAAAAAAAAA…", "AAAAEgAAAAHi7j…", "AAAACgAAAAAAAAAA…"]
      },
      "verdict": "detached",
      "accepted": false,
      "reason": null,
      "after": [],
      "differences": [
        {
          "kind": "missing",
          "entry": "CB4I…JYMK Shares(GDDL…7R6I)",
          "before": null,
          "intended": "100",
          "detached": null
        }
      ],
      "callStillWorks": false
    }
  ]
}
```

Addresses and `args` are printed in full. They are shortened here to fit.

| Field | Meaning |
| --- | --- |
| `root` | Where the entry starts. `null` for a contract creation. |
| `root.args` | The arguments of that call, each one an `ScVal` in base64 XDR, in order. `call` has them too. |
| `verdict` | `tied`, `covered`, `refused`, `detached`, `broken` or `skipped`. See [Concepts](../concepts.md#verdicts). |
| `accepted` | Whether `--allow` accepts this finding. Always `false` when an invariant broke or the verdict is not `detached`. |
| `reason` | Why it was refused or skipped, or the broken invariants. Otherwise `null`. |
| `after` | Positions in `findings` of stray entries that had to be submitted first. |
| `differences` | Ledger entries that end up differently from the whole call: `missing`, `extra` or `changed`. |
| `callStillWorks` | Whether the call itself still works after the replay. `null` when nothing was replayed. |

Inside `differences`:

| Field | Meaning |
| --- | --- |
| `kind` | `missing`, `extra` or `changed`. |
| `entry` | A name for people. Its wording can change. |
| `before` | What the entry holds before the call. |
| `intended` | What it holds after the whole call. |
| `detached` | What it holds after the replay. |

The last three are whole numbers in decimal, as strings, because they can be larger than a JavaScript number
holds exactly. `null` has two meanings:

- **Only some are `null`:** the entry does not exist at those moments. That is not the same as `"0"`.
- **All three are `null`:** the values are not shown. At least one is not a whole number, or the entry is
  temporary and `--later` may have outlived it.

## `entries`

```json
{
  "version": 1,
  "call": { "contract": "CB4I…", "function": "deposit", "args": ["AAAAEgAAAAAAAAAA…", "AAAACgAAAAAAAAAA…"] },
  "source": "GBTC…",
  "entries": [
    {
      "authorizer": "GDDL…",
      "root": {
        "contract": "CDLZ…",
        "function": "transfer",
        "args": ["AAAAEgAAAAAAAAAA…", "AAAAEgAAAAHi7j…", "AAAACgAAAAAAAAAA…"]
      },
      "expires": 6407600,
      "coveredBySource": false,
      "tie": "stray",
      "exposed": true
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `root` | Where the entry starts. `null` for a contract creation. |
| `root.args` | The arguments of that call, as in `replay`. `call` has them too. |
| `expires` | The last ledger in which the entry can be used. `null` when `coveredBySource` is true. |
| `coveredBySource` | The transaction's own signature carries this entry. |
| `tie` | `tied`, `stray` or `creation`. |
| `exposed` | Someone who sees the transaction could take this entry out of it. |
