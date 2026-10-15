#!/bin/sh
# Runs ./seprobe as a LaunchDaemon under user "nobody" (no login session), prints its output, cleans up.
set -e
# pid whose ancestry to walk: the shell that ran sudo (its parent chain belongs to the invoking user)
TARGET=${1:?usage: sudo $0 \$\$   (pass your shell pid)}
DIR=$(cd "$(dirname "$0")" && pwd)
BIN=/private/var/tmp/seprobe.bin; LOG=/private/var/tmp/seprobe.log; PLIST=/private/var/tmp/dev.pawel.seprobe.plist
cp "$DIR/seprobe" "$BIN"; chmod 755 "$BIN"; rm -f "$LOG"; touch "$LOG"; chown nobody "$LOG"
cat > "$PLIST" <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>dev.pawel.seprobe</string>
<key>ProgramArguments</key><array><string>$BIN</string><string>$TARGET</string></array>
<key>UserName</key><string>nobody</string>
<key>RunAtLoad</key><true/>
<key>StandardOutPath</key><string>$LOG</string>
<key>StandardErrorPath</key><string>$LOG</string>
</dict></plist>
P
launchctl bootout system/dev.pawel.seprobe 2>/dev/null || true
launchctl bootstrap system "$PLIST"
sleep 3
launchctl bootout system/dev.pawel.seprobe 2>/dev/null || true
echo "---- probe output (as LaunchDaemon, user nobody) ----"; cat "$LOG"
rm -f "$BIN" "$PLIST" "$LOG"
