#!/bin/bash
# Double-click to run Firewall Blame-Finder with on-screen dialogs.
cd "$(dirname "$0")" || exit 1
./Firewall-BlameFinder-macOS.sh --ui
osascript -e 'tell application "Terminal" to close (every window whose name contains "Firewall BlameFinder")' >/dev/null 2>&1 &
exit 0
