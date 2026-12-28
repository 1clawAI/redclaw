# VHS tape — reproducible recording of `redclaw demo`.
# Regenerate from the repo root (after `cargo build -p redclaw-cli`):
#   vhs examples/demo.tape
# Requires: vhs, ttyd, ffmpeg. The PATH line below assumes Homebrew on macOS;
# adjust the base dirs for your platform, or put `redclaw` on PATH and drop it.

Output examples/demo.gif

Set Shell "bash"
Set FontSize 12
Set Width 1000
Set Height 960
Set Padding 20
Set Theme "Catppuccin Mocha"
Set TypingSpeed 55ms

# Make the freshly-built binary runnable as `redclaw`, with a working base PATH.
Hide
Type "export PATH=$PWD/target/debug:/opt/homebrew/bin:/usr/bin:/bin"
Enter
Type "clear"
Enter
Show

Sleep 700ms
Type "redclaw demo"
Sleep 800ms
Enter
Sleep 5s
