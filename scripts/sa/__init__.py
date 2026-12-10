import os
import re

VERSION = "0.1.0"


def _home(home):
    return (home or os.path.expanduser("~")).rstrip("/")


def tilde(path, home=None):
    """Path with the home directory written as ~, so no user name ends up in the output. Only the home directory
    itself and what is inside it change: /Users/bobby is not under /Users/bob. None and "" come back as they were."""
    h = _home(home)
    if not path or not h:
        return path
    if path == h:
        return "~"
    return "~" + path[len(h):] if path.startswith(h + "/") else path


def tilde_text(text, home=None):
    """Free text with every occurrence of the home directory written as ~ (where it is a whole name: followed by `/`,
    the end, or anything that cannot continue a name, such as `:` in a PATH list or a space)."""
    h = _home(home)
    if not text or not h:
        return text
    return re.sub(re.escape(h) + r"(?![A-Za-z0-9_-])", "~", text)
