"""Helpers the test modules share (not a runtime file)."""
import os
import pwd
import re
import socket


def private_hits(text):
    """Private bits found in text: the home directory, any /Users/<name>, the user name or the host name as a word.
    One check for every module's output, so no module is held to a looser one. A host name of three characters or
    fewer is not looked for: it would match ordinary words."""
    home = os.path.expanduser("~")
    hits = []
    if home in text:
        hits.append("home")
    hits += re.findall(r"/Users/[^/\s\"']+", text)
    user = pwd.getpwuid(os.getuid()).pw_name
    if re.search(r"(?<![\w.-])" + re.escape(user) + r"(?![\w.-])", text):
        hits.append("user name")
    host = socket.gethostname().split(".")[0]
    if len(host) > 3 and re.search(r"(?<![\w.-])" + re.escape(host) + r"(?![\w.-])", text):
        hits.append("host name")
    return hits
