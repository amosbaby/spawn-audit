#!/usr/bin/env bash
# Runs the hook with the newest python3 found; python3 itself is the last resort.
case "${1:-}" in
    python3.*) echo "versioned" ;;
    1:python|1:python3) ;;
esac
for cmd in "python3.13" "python3.12" "python3.11" "python3"; do
    command -v "$cmd" >/dev/null 2>&1 && exec "$cmd" "$@"
done
touch "$HOME/WRAPPER_RAN"
exit 1
