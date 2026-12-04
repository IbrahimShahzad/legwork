# Call-ID rules

Some B2BUAs give the outgoing leg a new Call-ID.
legwork then shows the two legs as separate calls.
A rules file tells legwork how that B2BUA builds its Call-IDs, so it can group the legs again.

## Where the file goes

- macOS: `~/Library/Application Support/legwork/call_id_rules.json`
- Linux: `~/.local/share/legwork/call_id_rules.json`

legwork only reads this file. It never changes it.
No file means no rules.
Changes apply the next time legwork starts.

## Format

```json
{
  "rules": [
    {
      "name": "acme",
      "match": "^ACME-(?P<id>[A-Z2-7]{16})-[a-z0-9]+$",
      "derive": {
        "parts": ["call_id", "from_tag"],
        "separator": "\u0000",
        "hash": "sha256",
        "bytes": 10,
        "encoding": "base32"
      }
    }
  ]
}
```

| Field | Required | Meaning |
|---|---|---|
| `name` | yes | 1 to 32 characters: letters, digits, `_` or `-`. Must be unique. Cannot be `icid`, `sid` or `session`. |
| `match` | yes | Regex for the Call-ID, in Rust `regex` syntax. Must have a group named `id`. |
| `derive.parts` | yes | What to join: `"call_id"`, `"from_tag"`, `"to_tag"` or `{"text": "..."}`. |
| `derive.separator` | no | Put between parts. Default: nothing. `"\u0000"` is a zero byte. |
| `derive.hash` | yes | `none`, `md5`, `sha1`, `sha256` or `sha512`. |
| `derive.bytes` | no | Keep only the first N bytes of the hash. Not with `none`. |
| `derive.encoding` | with a hash | `hex`, `base32`, `base32hex`, `base64` or `base64url`. Not with `none`. |
| `derive.padding` | no | Keep `=` padding. Default: off. Not with `none` or `hex`. |
| `derive.lowercase` | no | Lowercase the result. Default: off. Not with `none`. |

## How it works

Each rule gives a SIP message up to two ids:

1. Carried id: the `id` group, if `match` fits the Call-ID.
2. Derived id: the parts, joined, hashed, cut and encoded as `derive` says.

A message without one of the parts, such as no From tag, gets no derived id.
Calls with the same id show up together as one group in the Call List.
Press `L` to link them.

## Example: a B2BUA that hashes the Call-ID

ACME builds the new Call-ID like this:

```
ACME-<base32 of the first 10 bytes of sha256(Call-ID, 0x00, From tag)>-<random>
```

The rule above describes it.

- Incoming leg: `Call-ID: call1@ue`, From tag `t1`, derived id `acme:YFBD4HMB4JSXHWMD`.
- Outgoing leg: `Call-ID: ACME-YFBD4HMB4JSXHWMD-x7k2`, carried id `acme:YFBD4HMB4JSXHWMD`.

Same id, so the two legs are grouped.

## Example: a B2BUA that keeps the old Call-ID

The new Call-ID is `b2b-<old Call-ID>`. Nothing to hash:

```json
{
  "rules": [
    {
      "name": "embed",
      "match": "^b2b-(?P<id>.+)$",
      "derive": { "parts": ["call_id"], "hash": "none" }
    }
  ]
}
```

- Incoming leg: its Call-ID is the id.
- Outgoing leg: the `id` group is the id.

## What you see

- The "Can link with" box says why a call belongs: `Call-ID rule acme id YFBD4HMB… equals this call`.
- A call tied through another call names that call instead of "this call".
- An id shared by more than 32 calls is not suggested.

## Errors

A bad file turns off all rules. Settings still load.
The status line says what is wrong, for example:

```
call-id rules not loaded: rule acme: match has no group named id
```
