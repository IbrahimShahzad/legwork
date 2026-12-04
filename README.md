# legwork

Terminal viewer for SIP and Diameter call flows in pcap files.

![legwork showing a call flow](docs/demo.gif)

## What it does

- Opens pcap and pcapng files.
- Opens gzip and zstd compressed captures directly.
- Lists every SIP call and Diameter session.
- Draws a call as a ladder diagram.
- Reads SIP over UDP, TCP and SCTP.
- Reads Diameter over TCP and SCTP.
- Shows DNS lookups and names hosts from the answers.
- Groups the legs of one call by icid or Session-ID.
- Groups B2BUA legs with your own Call-ID rules.
- Merges captures taken on several hosts into one flow.
- Compares two messages field by field.
- Saves notes and highlights per capture.
- Exports a flow as SVG.
- Copies a message, a hex dump or a Wireshark filter.

## Install

```
brew install IbrahimShahzad/tap/legwork
```

Or build it yourself. Needs Rust.

```
cargo install --locked --path .
```

Install fzf to search every folder below with ctrl-f in the open picker. Optional.

## Use

Start it in the folder with your captures:

```
cd ~/captures
legwork
legwork call.pcap
legwork --version
```

- `o` opens a capture.
- `enter` opens the call under the cursor.
- `?` lists all keys.
- `q` quits.

## Files

legwork keeps its files in `~/Library/Application Support/legwork/` on macOS and `~/.local/share/legwork/` on Linux.

- `settings.json` holds ports and host names. Change it with `s`.
- `call_id_rules.json` is optional. See [docs/call-id-rules.md](docs/call-id-rules.md).

## License

MIT. See [LICENSE](LICENSE).
