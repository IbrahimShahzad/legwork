# Records docs/demo.gif, the demo shown in the README.
#
# Run it from the repository root:
#
#   vhs docs/demo.tape
#
# The capture is written by examples/demo_capture.rs into a temporary
# folder. HOME points at a fresh folder there too, so the recording shows
# no recent captures or saved tabs. Its only file is the Call-ID rule from
# docs/call-id-rules.md that groups the two legs of the relayed call.

Output docs/demo.gif

Require cargo

Set Shell "bash"
# Menlo at 13 points in 1214 by 528 pixels gives a 144 by 32 terminal,
# wide enough for every Call List column. Menlo ships with macOS.
Set FontFamily "Menlo"
Set FontSize 13
Set Width 1214
Set Height 528
Set Padding 16
Set TypingSpeed 60ms
Set Framerate 25

# Setup, not recorded. The marker is computed so that only the output of
# echo matches the Wait, never the typed command.
Hide
Type@5ms "export DEMO=$(mktemp -d)"
Enter
Type@5ms "cargo run --release --quiet --example demo_capture -- $DEMO/demo.pcap >/dev/null && cargo build --release --quiet && echo setup-$((40 + 2))"
Enter
Wait+Screen@600s /setup-42/
# cargo needs the real HOME, so HOME changes only after the build.
Type@5ms "export PATH=$PWD/target/release:$PATH HOME=$DEMO/home TZ=UTC"
Enter
Type@5ms `RULES='{"rules":[{"name":"embed","match":"^b2b-(?P<id>.+)$","derive":{"parts":["call_id"],"hash":"none"}}]}'`
Enter
# The data folder on macOS, then on Linux.
Type@5ms `for d in "$HOME/Library/Application Support/legwork" "$HOME/.local/share/legwork"; do mkdir -p "$d" && echo "$RULES" > "$d/call_id_rules.json"; done`
Enter
Type@5ms "cd $DEMO && clear"
Enter
Sleep 1s
Show
Sleep 400ms

# Open the capture: the Call List shows a MESSAGE, the two legs that the
# Call-ID rule puts in group A, a Diameter session and a busy call.
Type "legwork demo.pcap"
Sleep 600ms
Enter
Sleep 2s

# On the first leg the Can link with box names the second leg. L links them.
Down
Sleep 1.8s
Type "L"
Sleep 1.2s

# The ladder of both legs, lanes named from the DNS answers.
Enter
Sleep 2s

# Step down the arrows; the message pane follows the cursor.
Down
Sleep 800ms
Down
Sleep 800ms
Down
Sleep 800ms
Down
Sleep 1s

# Mark the first INVITE as A, then compare it with the INVITE of the
# second leg.
Type "gg"
Sleep 600ms
Space
Sleep 800ms
Down 2
Sleep 600ms
Space
Sleep 2.5s

# Only the fields that differ.
Type "d"
Sleep 2.2s

# Back to the flow, back to the Call List, and quit.
Escape
Sleep 800ms
Escape
Sleep 1s
Type "q"
Sleep 1.5s
Type "y"
Sleep 800ms

# Remove the temporary folder, not recorded.
Hide
Type@5ms `rm -rf "$DEMO"`
Enter
