# Call-ID rules

Some B2BUAs give the outgoing leg a new Call-ID, so legwork cannot see that
two calls belong together. A Call-ID rules file teaches legwork how that
B2BUA builds its Call-IDs. legwork then ties the legs into one cluster in
the Call List, the same way it does for calls that share a charging id.

## Where the file goes

Put `call_id_rules.json` in the legwork data folder, next to
`settings.json`:

- macOS: `~/Library/Application Support/legwork/`
- elsewhere: the `legwork` folder inside the user data directory
  (`dirs::data_dir()`, for example `~/.local/share/legwork/` on Linux).

legwork only reads this file. It never writes or deletes it. Without the
file there are no rules.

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
| `name` | yes | 1 to 32 characters from `A-Z a-z 0-9 _ -`; unique in the file; not `icid`, `sid` or `session`. Prefix of the ids the rule makes and the name shown in reasons. |
| `match` | yes | Regex (Rust `regex` syntax) applied to the Call-ID value. Must have a capture group named `id`. |
| `derive.parts` | yes | Non-empty list. Each entry is `"call_id"`, `"from_tag"`, `"to_tag"`, or `{"text": "<fixed text>"}` for a constant such as a cookie. |
| `derive.separator` | no | Text put between parts. Default empty. `"\u0000"` is a zero byte. |
| `derive.hash` | yes | `none`, `md5`, `sha1`, `sha256` or `sha512`. |
| `derive.bytes` | no | Keep the first N bytes of the digest, 1 to the digest length. Default: all. Not allowed with `none`. |
| `derive.encoding` | with a hash | `hex`, `base32`, `base32hex`, `base64` or `base64url` (RFC 4648 alphabets; hex is lowercase). Not allowed with `none`. |
| `derive.padding` | no | Keep `=` padding. Default false. Not allowed with `none` or with `hex`. |
| `derive.lowercase` | no | Lowercase the encoded text. Default false. Not allowed with `none`. |

For every SIP message and every rule, legwork makes up to two ids named
`<name>:<id>`:

1. Carried id: if `match` matches the Call-ID, the text of the `id` group.
2. Derived id: the listed parts of the message, joined with the separator,
   hashed, truncated and encoded as `derive` says. A message that lacks a
   part (for example it has no From tag) gets no derived id.

Calls that carry the same id are suggested together in one cluster; press
`L` to link them.

## Example: a hash-based B2BUA

The made-up ACME B2BUA starts a new call for the outgoing leg. Its new
Call-ID is

```
ACME-<base32 of the first 10 bytes of sha256(Call-ID, 0x00, From tag)>-<random>
```

where Call-ID and From tag are those of the incoming leg. The rule above
describes this. For an incoming INVITE with `Call-ID: call1@ue` and From
tag `t1`, the derived id is `acme:YFBD4HMB4JSXHWMD`. The outgoing INVITE
with `Call-ID: ACME-YFBD4HMB4JSXHWMD-x7k2` carries the same id through the
`match` group, so both calls land in one cluster.

## Example: a B2BUA that embeds the old Call-ID

If the B2BUA builds the new Call-ID as `b2b-<old Call-ID>`, nothing needs
hashing. Use `hash: none`; the id is the joined parts as they are:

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

The outgoing leg carries the old Call-ID through the `id` group. The
incoming leg derives its own Call-ID unchanged. Both give the same id.

## What you see

- Calls tied by a rule appear in one cluster in the Call List.
- The "Can link with" box names the rule and the id, for example
  `Call-ID rule acme id YFBD4HMB... equals this call`. A call that shares
  no id with the call under the cursor, and is in the cluster through a
  third call, names that call instead, for example
  `Call-ID rule acme id 7QK3VZ2M... equals ACME-YFBD4HMB4JSXHWMD...`.
- `L` links the calls of the cluster like any other suggestion.
- An id shared by more than 32 calls is not suggested.

## Errors

If the file cannot be read, is not valid JSON, or holds an invalid rule,
legwork uses no rules at all and shows one error in the status line at
start, for example `call-id rules not loaded: rule acme: match has no group
named id`. Settings, recent files and tabs load as usual.

Changes to the file apply at the next start.
