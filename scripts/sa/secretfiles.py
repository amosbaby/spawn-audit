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
STARTUP_NAMES = (".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout")  # the names zsh itself reads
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
    """True for a zsh start-up file, a backup of one (.zshrc.bak-…) or a *.zsh / *.sh / *.bash file, and never for a
    file whose name (or whose link target's name) is on the secret list.

    A symlink named like a start-up file (.zshrc, .zshenv, .zprofile, .zlogin, .zlogout) is accepted whatever it points
    to: zsh itself reads that name, and dotfiles repositories call the real file anything (dot_zshrc, config).
    Any other name has to be a shell file on both ends: a link called notes.zsh to some settings.json is not one."""
    name = os.path.basename(path.rstrip("/"))
    try:
        target = os.path.basename(os.path.realpath(path))
    except OSError:
        target = name
    if is_secret_file(path):
        return False
    if name in STARTUP_NAMES:
        return True
    return all(SHELL_FILE.match(n) for n in (name, target) if n)
