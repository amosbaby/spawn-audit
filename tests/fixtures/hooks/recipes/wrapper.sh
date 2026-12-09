#!/bin/bash
py="$HOME/.pyenv/versions/3.12.2/bin/python3"
[ -x "$py" ] || py=python3
exec "$py" "$HOME/.claude/hooks/my_hook.py" "$@"
