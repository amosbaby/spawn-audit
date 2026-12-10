"""Files this tool refuses to open, decided by name alone. One list for every module that opens a file named by
the user, by a start-up line or by a hook (docs/DESIGN.md, 隐私与安全 rule 1).

The check is on the name, never on the content: deciding by content would mean reading the file first.
"""
import fnmatch
import os
import re

SECRET_GLOBS = (
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.keystore", "*.jks",
    "id_rsa*", "id_ed25519*", "id_ecdsa*", "id_dsa*",
    "credentials*", "secrets.*", ".npmrc", ".netrc", ".pgpass", ".git-credentials",
    "*token*", "*secret*", "*credential*", "*password*", "*passwd*",
)
NOT_SECRET = (".env.example", ".env.sample", ".env.template")

# What `spawn_audit.py lines` may show: zsh start-up files, their backups, and shell files they source.
SHELL_FILE = re.compile(r"^(?:\.?(?:zshrc|zshenv|zprofile|zlogin|zlogout)(?:[._-].*)?|.+\.(?:zsh|sh|bash))$")


def _is_secret_name(name):
    name = name.lower()
    if name in NOT_SECRET:
        return False
    return any(fnmatch.fnmatchcase(name, g) for g in SECRET_GLOBS)


def is_secret_file(path):
    """True when the file's name, or the name of what a symlink at that path points to, is on the list."""
    names = {os.path.basename(path.rstrip("/"))}
    try:
        names.add(os.path.basename(os.path.realpath(path)))
    except OSError:
        pass
    return any(_is_secret_name(n) for n in names if n)


def is_shell_file(path):
    """True for a zsh start-up file, a backup of one (.zshrc.bak-…) or a *.zsh / *.sh / *.bash file. For a symlink the
    name of what it points to has to be one too: a link called notes.zsh to some settings.json is not a shell file
    (is_secret_file looks at both names as well). A dotfiles setup passes: ~/.zshrc -> ~/dotfiles/zshrc."""
    names = {os.path.basename(path.rstrip("/"))}
    try:
        names.add(os.path.basename(os.path.realpath(path)))
    except OSError:
        pass
    return all(SHELL_FILE.match(n) for n in names if n)
