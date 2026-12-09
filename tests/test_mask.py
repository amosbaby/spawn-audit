"""Tests for sa/mask.py.

Every "secret" in this file is made up and none is a credential that works anywhere. The few strings that have the
shape of a real key (they come from the reviewer's probe) are put together from pieces, so that a secret scanner does
not mistake this file for a leak.
"""
import os
import random
import re
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from sa import mask

E = "…"
S = "SYNTH-s3cr3t-Zx9Qw7"  # a secret that looks generated: must never be shown, wherever it stands
W = "synthplainword"       # a secret that is a plain lower-case word: hidden where a rule says so, see KNOWN_GAPS

GH_SHAPED = "ghp_" + "0123456789abcdefghi"  # 23 characters, one short of the old 24-character rule
B64_SHAPED = "AbCd+EfGh/IjKl+MnOp/" + "QrSt+UvWx/Yz01+2345/6789"
JWT_SHAPED = ".".join(("eyJ" + "hbGciOi", "eyJ" + "zdWIiOiIxMjM0", "SflKxwRJ" + "SMeKKF2QT4"))
AWS_SHAPED = "AKIA" + "IOSFODNN7" + "EXAMPLE"
PEM_SHAPED = "MIIEvQIBADANBg" + "kqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7+abc/def+ghij"

# The reviewer's 75 probes, as they were in mask_probe.py: (label, line, substrings that must not survive).
# With the old block-list rules 44 of them showed a secret.
PROBE = [
    ("alias curl -u", "alias x='curl -u admin:hunter2 https://api.example.com'", ["hunter2"]),
    ("export two, 2nd short secret", "export A=1 B=s3cr3t", ["s3cr3t"]),
    ("typeset -x TOKEN", "typeset -x TOKEN=abc123", ["abc123"]),
    ("url with creds in command", "git clone https://bob:hunter2@host.example/x.git", ["hunter2"]),
    ("url creds in assignment w/ $(", "export REPO=\"https://bob:hunter2@host/$(basename $PWD)\"", ["hunter2"]),
    ("-p password arg", "mysql -u root -phunter2 -e 'select 1'", ["hunter2"]),
    ("--password arg", "docker login -u me --password hunter2 registry.example", ["hunter2"]),
    ("--password= arg", "docker login -u me --password=hunter2 registry.example", ["hunter2"]),
    ("short secret plain cmd", "echo hunter2 | sudo -S true", ["hunter2"]),
    ("heredoc body line", "password hunter2", ["hunter2"]),
    ("heredoc body netrc", "machine api.example.com login bob password hunter2", ["hunter2"]),
    ("multi-line quoted middle", "  hunter2-part-two", ["hunter2"]),
    ("multi-line $( middle", "  --header 'X-Api-Key: hunter2' \\", ["hunter2"]),
    ("trailing comment", "plugins=(git) # old token was hunter2", ["hunter2"]),
    ("prefix assignment + cmd", "GH_TOKEN=hunter2 gh api user", ["hunter2"]),
    ("prefix assignment plain name", "FOO=hunter2 some-cmd", ["hunter2"]),
    ("array assignment", "tokens=(hunter2 other9)", ["hunter2", "other9"]),
    ("assoc array elem", "creds[github]=hunter2", ["hunter2"]),
    ("${VAR:=default}", ": ${API_TOKEN:=hunter2}", ["hunter2"]),
    ("${VAR:-default}", "export X=\"$(echo ${API_TOKEN:-hunter2})\"", ["hunter2"]),
    ("non-secret name with $( then literal", "export FOO=\"$(date)-hunter2\"", ["hunter2"]),
    ("non-secret name $( with secret arg",
     "export FOO=\"$(curl -s -H 'Authorization: Bearer hunter2' https://x)\"", ["hunter2"]),
    ("non-secret name $( then 2nd secret assign", "A=$(date) PASSWORD=hunter2", ["hunter2"]),
    ("export -x style flags", "export -x TOKEN=hunter2", ["hunter2"]),
    ("typeset -gx", "typeset -gx TOKEN=hunter2", ["hunter2"]),
    ("local -r", "local -r pw=hunter2", ["hunter2"]),
    ("setenv style", "setenv TOKEN hunter2", ["hunter2"]),
    ("export NAME (space) value zsh typo", "export TOKEN hunter2", ["hunter2"]),
    ("launchctl setenv", "launchctl setenv API_KEY hunter2", ["hunter2"]),
    ("git config", "git config --global url.\"https://oauth2:hunter2@gitlab.example/\".insteadOf "
                   "https://gitlab.example/", ["hunter2"]),
    ("npm config set", "npm config set //registry.npmjs.org/:_authToken hunter2", ["hunter2"]),
    ("echo to file", "echo 'machine x login y password hunter2' >> ~/.netrc", ["hunter2"]),
    ("full-width equals", "export TOKEN\uff1dhunter2", ["hunter2"]),
    ("chinese prefix before name", "别名;TOKEN=hunter2", ["hunter2"]),
    ("name after quote", "eval \"TOKEN=hunter2\"", ["hunter2"]),
    ("name after backtick", "x=`TOKEN=hunter2 cmd`", ["hunter2"]),
    ("env cmd", "env TOKEN=hunter2 cmd", ["hunter2"]),
    ("export after &&", "[[ -f x ]]&&export TOKEN=hunter2", ["hunter2"]),
    ("export after then", "if true; then export TOKEN=hunter2; fi", ["hunter2"]),
    ("tab indented", "\texport\tTOKEN=hunter2", ["hunter2"]),
    ("secret name $( with literal prefix", "export API_KEY=\"sk-$(cat ~/.k)\"", ["sk-"]),
    ("secret $( args", "export NPM_TOKEN=\"$(cat ~/.npm_token)\"", ["npm_token"]),
    ("secret backtick", "export NPM_TOKEN=`cat ~/.npm_token`", ["npm_token"]),
    ("nonsecret backtick + literal", "export FOO=`date`hunter2", ["hunter2"]),
    ("nonsecret name $( cmd with password", "export DBURL=\"postgres://u:hunter2@$(hostname)/db\"", ["hunter2"]),
    ("hash in middle not comment", "export PS1='%# ' TOKEN=hunter2", ["hunter2"]),
    ("23-char secret bare", "curl -H " + GH_SHAPED + " https://x", [GH_SHAPED]),
    ("base64 w/ + and /", "openssl enc -k " + B64_SHAPED, ["AbCd+EfGh", "QrSt+UvWx"]),
    ("hex with colons", "ssh-add -d aa:bb:cc:dd:ee:ff:00:11", []),
    ("jwt with dots", "curl -H 'Authorization: Bearer " + JWT_SHAPED + "' https://x",
     ["eyJhbGciOi", "SflKxwRJSMeKKF2QT4"]),
    ("AWS key 20 chars", "aws configure set aws_access_key_id " + AWS_SHAPED, [AWS_SHAPED]),
    ("function call arg", "login_to_vault hunter2", ["hunter2"]),
    ("case-insens. name lower", "export github_pat=hunter2 other=$(date)", ["hunter2"]),
    ("name 'PAT' not in list w/ $(", "export GITHUB_PAT=\"hunter2$(true)\"", ["hunter2"]),
    ("name 'PASS' not in list w/ $(", "export DB_PASS=\"hunter2$(true)\"", ["hunter2"]),
    ("name 'PWD' not in list w/ $(", "export MYSQL_PWD=\"hunter2$(true)\"", ["hunter2"]),
    ("name 'DSN' w/ $(", "export SENTRY_DSN=\"https://abc123@o1.ingest.sentry.io/$(id -u)\"", ["abc123"]),
    ("zstyle", "zstyle ':foo:bar' password hunter2", ["hunter2"]),
    ("continuation line after backslash", "    hunter2 \\", ["hunter2"]),
    ("here-string", "cmd <<< hunter2", ["hunter2"]),
    ("comment-ish w/ leading cmd", ": # hunter2", ["hunter2"]),
    ("$'..' quoting", "export TOKEN=$'hunter2'", ["hunter2"]),
    ("subscript w/ ]", "typeset -A m; m[a]=hunter2", ["hunter2"]),
    ("+= assignment", "TOKEN+=hunter2", ["hunter2"]),
    ("colon-prefixed npmrc style", "//registry.npmjs.org/:_authToken=hunter2", ["hunter2"]),
    ("dotted name (git/npm cfg)", "npm_config_registry.token=hunter2", ["hunter2"]),
    ("dash name (not shell) ", "x-api-key=hunter2", ["hunter2"]),
    ("json-ish", "  \"apiKey\": \"hunter2\",", ["hunter2"]),
    ("yaml-ish", "password: hunter2", ["hunter2"]),
    ("ssh pem line", PEM_SHAPED, ["BAQEFAASCBKcw", "ghij"]),
    ("export with $(( arithmetic", "export FOO=$((1+2))hunter2", ["hunter2"]),
    ("process subst only", "export FOO=<(echo hunter2)", ["hunter2"]),
    ("secret name, close paren in quotes", "export API_KEY=\"$(echo ')' hunter2)\"", ["hunter2"]),
    ("secret name ${...} param default", "export API_KEY=${API_KEY:-hunter2}", ["hunter2"]),
    ("2nd assign after secret $( ", "export API_KEY=$(pass show k) OTHER=hunter2", ["hunter2"]),
]

# More attempts, by kind of trick: (label, line, substrings that must not survive).
HOSTILE = [
    # -- credentials as command arguments
    ("curl -u and a url", f"curl -u admin:{S} https://bob:{S}@host.example/x.git", [S, "admin", "bob"]),
    ("-u and -p glued", f"mysql -uroot -p{S}", [S, "root"]),
    ("--password=", f"mysql --password={S} db", [S]),
    ("-H bearer", f'curl -H "Authorization: Bearer {S}" https://api.example/x', [S, "Bearer", "api.example"]),
    ("absolute echo", f"/bin/echo something {S}", [S, "something"]),
    ("plain word after -p", f"sshpass -p {W} ssh host", [W]),
    ("plain word after --token", f"tool --token {W} run", [W]),
    ("plain word after --api-key=", f"tool --api-key={W}", [W]),
    ("plain word after -H", f"curl -H {W} host", [W]),
    ("plain word after a cluster ending in k", f"tool -fsk {W}", [W]),
    ("plain word after a long cluster ending in u", f"curl -fsSLu {W} host", [W]),
    ("plain word after an option that is itself hidden", f"tool --Password {W}", [W]),
    ("two credential options in a row", f"tool --user --password {W}", [W]),
    ("-- between the option and its value", f"tool -p -- {W}", [W]),
    ("an empty string between the option and its value", f"tool --password '' {W}", [W]),
    ("a space after --password=", f"tool --password= {W}", [W]),
    ("-P", f"zip -P {W} a.zip a", [W]),
    ("-w", f"tool -w {W}", [W]),
    ("--pw", f"tool --pw {W}", [W]),
    ("builtin echo", f"builtin echo {W}", [W]),
    ("command echo", f"command echo {W}", [W]),
    ("escaped echo", f"\\echo {W}", [W]),
    ("env echo", f"env echo {W}", [W]),
    ("xargs echo", f"tool | xargs echo {W}", [W]),
    ("echo NAME=path", f"echo FOO=/srv/{W}", [W]),
    ("NAME=path after a secret-named assignment", f"tool API_TOKEN=x FOO=/srv/{W}", [W]),
    ("echo", f"echo {W} | sudo -S true", [W]),
    ("print", f"print -r -- {W}", [W]),
    ("printf", f"printf '%s\\n' {W}", [W]),
    ("bare login", f"login {W}", [W]),
    ("after the bare word password", f"tool password {W} more {W}", [W]),
    ("git config user.password", f"git config --global user.password {W}", [W]),
    ("security -w", f"security add-generic-password -a me -s svc -w {S}", [S]),
    ("docker -e", f"docker run -e API_TOKEN={W} image", [W]),
    ("env", f"env API_TOKEN={W} tool", [W]),
    ("sudo -u", f"sudo -u {W} tool", [W]),
    ("user@host", f"ssh {W}@host.example", [W]),
    ("scp style", f"scp file {W}@host.example:/tmp/", [W]),
    # -- assignments
    ("prefix assignment, $( later on the line", f'MYSQL_PWD={S} some-command "backup-$(date +%F).sql"', [S]),
    ("url inside $( of a plain name", f'export FOO="$(echo -n postgres://u:{S}@db/x)"', [S]),
    ("plain value", f"export EDITOR={W}", [W]),
    ("prefix plain value", f"FOO={W} tool", [W]),
    ("three prefix assignments", f"A=1 B={S} C=3 tool", [S]),
    ("declare -x", f"declare -x TOKEN={S}", [S]),
    ("readonly", f"readonly PW={W}", [W]),
    ("two locals", f"local a={W} b={W}", [W]),
    ("array +=", f"X+=({W})", [W]),
    ("array of two", f"typeset -a arr=({W} {S})", [W, S]),
    ("open array", f"arr=({W}", [W]),
    ("subscript and value", f"m[{W}]={W}", [W]),
    ("value glued to ${}", f"export X=${{HOME}}{W}", [W]),
    ("value after a variable and a dash", f"export X=$HOME-{W}", [W]),
    ("value after $( )", f'export X="$(date)-{W}"', [W]),
    ("path list with a bare piece", f"export PATH=$PATH:{W}", [W]),
    ("path list starting bare", f"export PATH={W}:$PATH", [W]),
    ("tilde-user", f"export X=~{W}", [W]),
    ("secret name, path value", f"export API_KEY=/{W}/x", [W]),
    ("secret name, variable value", f"export API_KEY=$A/{W}", [W]),
    ("secret name, pipeline in $( )", f'export API_KEY="$(tool get | grep {W})"', [W, "grep"]),
    ("secret name, two substitutions", f'export API_KEY="$(tool)$(echo {W})"', [W]),
    ("secret name, space after =", f"export API_KEY= {W}", [W]),
    ("secret name prefix, space after =", f"API_KEY= {W}", [W]),
    ("secret name prefix, space after =, two words", f"API_KEY= {W} then", [W, "then"]),
    ("secret name, space before =", f"export API_KEY = {W}", [W]),
    ("key = value at the start of the line", f"API_KEY = {W}", [W]),
    ("key = value, lower-case", f"aws_secret_access_key = {W}", [W]),
    ("key = value, short key", f"user = {W}", [W]),
    ("key =value", f"key ={W}", [W]),
    ("alias body", f"alias x='tool --token {W}'", [W]),
    ("global alias", f"alias -g T='{W}'", [W]),
    ("alias without quotes", f"alias x={W}", [W]),
    ("base64 with one = of padding", "tool SynthFakeAb=", ["SynthFake"]),
    ("base64 with two = of padding", "tool SynthFakeAbc==", ["SynthFake"]),
    # -- other statements
    ("eval string", f'eval "TOKEN={S} some-command"', [S]),
    ("eval plain", f'eval "TOKEN={W}"', [W]),
    (":= default", f": ${{API_TOKEN:={S}}}", [S]),
    (":= plain default", f": ${{API_TOKEN:={W}}}", [W]),
    (":- default inside a path", f'source "${{X:-{W}}}/init.zsh"', [W]),
    (":+ alternative", f"tool ${{X:+{W}}}", [W]),
    ("launchctl setenv", f"launchctl setenv NAME {S}", [S]),
    ("launchctl setenv, plain", f"launchctl setenv NAME {W}", [W]),
    ("setenv, plain", f"setenv NAME {W}", [W]),
    ("git config url", f'git config url."https://oauth2:{S}@host.example/".insteadOf https://host.example/', [S]),
    ("here-string", f"tool <<< {S}", [S]),
    ("here-string, glued", f"tool <<<{W}", [W]),
    ("here-string, quoted", f'tool <<< "{W}"', [W]),
    ("text after a heredoc delimiter", f"tool <<EOF {W}", [W]),
    ("text glued to a heredoc delimiter", f"tool <<EOF;{W}", [W]),
    ("heredoc delimiter is the secret", f"tool <<{S}", [S]),
    ("arithmetic then literal", f"export FOO=$((1+2)){S}", [S]),
    ("arithmetic then plain", f"export FOO=$((1+2)){W}", [W]),
    ("compared with ==", f'if [[ "$1" == {W} ]]; then', [W]),
    ("compared with =", f'[ "$1" = {W} ] && tool', [W]),
    ("compared after &&", f"[[ -n $A && $B != {W} ]]", [W]),
    ("case pattern", f"case $x in {S}) tool ;; esac", [S]),
    ("function name", f"{S}() {{ tool; }}", [S]),
    ("redirect target", f"tool > {S}", [S]),
    ("redirect target, glued", f"tool 2>{S}.log", [S]),
    ("redirect to something that is not a descriptor", f"tool >&{S}", [S]),
    ("redirect to a plain word", f"tool > {W}", [W]),
    ("comment", f"tool # {S}", [S]),
    ("comment, glued", f"tool #{W}", [W]),
    ("# inside a word", f"tool#{W}", [W]),
    ("after a command that is hidden", f"tool; {S} {W}; tool", [S, W]),
    ("capitals alone on a line", "SYNTHWORD", ["SYNTHWORD"]),
    ("capitals as a command", "SYNTHWORD run", ["SYNTHWORD"]),
    ("a capitalised word as a command", "tool && Synthword run", ["Synthword"]),
    # -- strings the old 24-character rule let through
    ("base64 with + and /", "tool SYNTH+abc/DEF+ghi/JKL+012/xyz=", ["SYNTH+abc", "JKL+012"]),
    ("three parts with dots", "tool SYNTHhdr9Zx.SYNTHpay7Qw.SYNTHsig5Rt", ["SYNTHhdr9Zx", "SYNTHsig5Rt"]),
    ("url with a password", f"git clone https://user:{S}@git.example/x.git", [S, "user", "git.example"]),
    ("url after an option", f"pip install --index-url https://u:{S}@pypi.example/simple pkg", [S]),
    ("url with a query", f"open https://example.com/?token={S}", [S]),
    ("url with a path, quoted", f'curl "https://hooks.example/services/{S}"', [S, "hooks.example"]),
    ("url with a plain password", f"curl ftp://user:{W}@host.example/", [W]),
    ("url without a scheme", f"curl user:{W}@host.example/x", [W]),
    ("20 characters, bare", "tool SYNTH0KEY1FAKE2TEST3", ["SYNTH0KEY1FAKE2TEST3"]),
    ("20 characters, in a path", "tool /srv/SYNTH0KEY1FAKE2TEST3/x", ["SYNTH0KEY1FAKE2TEST3"]),
    ("20 characters, as a variable", "tool $SYNTH0KEY1FAKE2TEST3", ["SYNTH0KEY1FAKE2TEST3"]),
    ("20 characters, as a command", "SYNTH0KEY1FAKE2TEST3 run", ["SYNTH0KEY1FAKE2TEST3"]),
    ("20 characters, as an option", "tool --synth0key1fake2test3", ["synth0key1fake2test3"]),
    ("20 characters, as a name", "SYNTH0KEY1FAKE2TEST3=1", ["SYNTH0KEY1FAKE2TEST3"]),
    ("hex in a path", "source /opt/deadbeef00cafe11deadbeef22cafe33/init.zsh", ["deadbeef00cafe11"]),
    ("hex, bare", "tool deadbeef00cafe11deadbeef22cafe33", ["deadbeef00cafe11"]),
    ("uuid shape in a path", "tool hooks/deadbeef-0000-4000-8000-00000000cafe", ["deadbeef-0000"]),
    ("30 letters in a path", "tool /srv/SynthFakeSynthFakeSynthFakeAb", ["SynthFake"]),
    ("27 lower-case letters in a path", "tool /srv/synthfakesynthfakesynthfake", ["synthfakesynth"]),
    ("21 lower-case letters in a path", "tool /srv/synthfakesynthfakesyn", ["synthfakesynth"]),
    ("16 characters with two numbers in a path", "tool /srv/synth1fake2word3x", ["synth1fake2"]),
    ("mixed case with a digit, short", "tool /srv/Zx9Qw7", ["Zx9Qw7"]),
    # -- lines that are not shell
    ("pem header", "-----BEGIN PRIVATE KEY-----", ["BEGIN", "PRIVATE"]),
    ("pem footer", "-----END PRIVATE KEY-----", ["END", "PRIVATE"]),
    ("a line of letters", "SynthFake" * 7, ["SynthFake"]),
    ("a line of base64", "SYNTH/fake+SYNTH/fake+SYNTH/fake+9==", ["SYNTH", "fake"]),
    ("yaml", f"password: {W}", [W]),
    ("yaml, indented", f"    password: {W}", [W]),
    ("yaml list item", f"- {W}", [W]),
    ("json", f'  "password": "{W}",', [W]),
    ("ini", f"aws_secret_access_key = {S}", [S]),
    ("toml", f'token = "{W}"', [W]),
    ("registry auth line", f"//registry.example/:_authToken={S}", [S]),
    ("netrc", f"machine git.example login me password {W}", [W]),
    ("http header", f"Authorization: Bearer {S}", [S, "Bearer"]),
    ("the secret alone", S, [S]),
    ("continuation line", f"    {S} \\", [S]),
    ("continuation line that starts with an option", f"    --header 'X-Api-Key: {W}' \\", [W]),
    ("ssh config", f"  IdentityFile ~/.ssh/{S}", [S]),
    ("key=value with dashes", f"x-api-key={W}", [W]),
    ("xml", f"<password>{W}</password>", [W]),
    ("a sentence", f"The password is {W}.", [W]),
    # -- white space and look-alike characters
    ("tabs", f"\texport\tTOKEN={S}", [S]),
    ("tab after =", f"export TOKEN=\t{W}", [W]),
    ("no-break space", f"export\u00a0TOKEN={W}", [W]),
    ("ideographic space", f"export\u3000TOKEN={W}", [W]),
    ("line separator", f"tool\u2028TOKEN={W}", [W]),
    ("zero-width space in the name", f"TOKEN\u200b={W}", [W]),
    ("zero-width space after the option", f"tool --token\u200b {W}x9", [W]),
    ("full-width =", f"export TOKEN\uff1d{W}", [W]),
    ("full-width first letter", f"\uff45xport TOKEN={W}", [W]),
    ("cyrillic first letter", f"\u0435xport TOKEN={W}", [W]),
    ("right-to-left override", f"export TOKEN=\u202e{W}", [W]),
    ("carriage return", f"export TOKEN={S}\r", [S]),
    ("carriage return in the middle", f"tool\rexport TOKEN={W}", [W]),
    ("several lines", f"tool\nexport TOKEN={S}\n{S}\n", [S]),
    ("nul", f"export TOKEN=\x00{S}", [S]),
    ("nul in a path", f"source /opt/\x00{W}", [W]),
    # -- quoting
    ("open double quote", f'export TOKEN="{S}', [S]),
    ("open single quote", f"export TOKEN='{W}", [W]),
    ("quotes glued together", f"""export X='a'"{W}"b""", [W]),
    ("escaped space", f"export X=a\\ {W}", [W]),
    ("backslash before the word", f"tool \\{W}", [W]),
    ("nested $( ) in quotes", f'tool "$(tool "{S}")"', [S]),
    ("echo inside $( )", f'x="$(echo {W})"', [W]),
    ("echo inside backticks", f"x=`echo {W}`", [W]),
    ("variable, dash, word", f"tool $HOME-{W}", [W]),
    ("variable, dot, word", f'tool "$HOME.{W}"', [W]),
    ("${} then word", f"tool ${{HOME}}{W}", [W]),
    ("word then variable", f"tool {W}$HOME", [W]),
    ("two references in one segment", f'tool "$A${{B}}/{W}$C"', [W]),
    ("brace expansion", f"tool {{a,{W}}}", [W]),
    ("ansi-c quotes", f"tool $'{W}'", [W]),
    ("locale quotes", f'tool $"{W}"', [W]),
    ("quote soup", f"""tool 'it'"'"'s {W}'""", [W]),
    ("quoted plain word", f'tool "{W}"', [W]),
    ("single-quoted plain word", f"tool '{W}'", [W]),
    ("single-quoted variable look-alike", f"tool '${W}'", [W]),
    ("process substitution", f"tool <(echo {W})", [W]),
    ("twelve levels of $( )", "tool " + "$(" * 12 + S + ")" * 12, [S]),
    ("twelve levels of $( ), plain", "tool " + "$(tool " * 12 + W + ")" * 12, [W]),
    ("unbalanced", f"tool $(({W}", [W]),
    ("stray closers", f"tool )}}]] {S}", [S]),
    # -- options
    ("--name=value", f"tool --name={W}", [W]),
    ("the secret as a long option", f"tool --{S}", [S]),
    ("the secret after one dash", f"tool -{S}", [S]),
    ("after a plus", f"tool +{W}", [W]),
    ("-p glued, plain", f"mysql -p{W}", [W]),
    ("upper-case long option", f"tool --Synthword", ["Synthword"]),
    # -- paths
    ("generated directory", f"source /opt/{S}/init.zsh", [S]),
    ("generated name under home", f"cd ~/{S}", [S]),
    ("token file", "source ~/.synth_token_file", ["synth_token_file"]),
    ("password directory", "tool ~/.synth-passwords/x", ["synth-passwords"]),
    ("relative path with capitals", "tool SynthAb/CdEfGh", ["SynthAb", "CdEfGh"]),
    ("path with a colon", f"tool /srv/x:{W}", [W]),
    ("path with a query", f"tool /srv/x?{W}", [W]),
]

# Lines that must come back exactly as they went in: the report is of no use without them.
VERBATIM = [
    'eval "$(starship init zsh)"',
    '[[ -n $TTY ]] && eval "$(starship init zsh)"',
    'eval "$(fnm env --use-on-cd --shell zsh)"',
    'eval "$(pyenv init - --no-rehash)"',
    'eval "$(fzf --zsh 2>/dev/null)"',
    'eval "$(zoxide init zsh)"',
    '[ -s "/opt/homebrew/opt/nvm/nvm.sh" ] && . "/opt/homebrew/opt/nvm/nvm.sh" --no-use',
    'source "$BREW_PREFIX/share/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh"',
    "autoload -Uz compinit && compinit",
    "eval `/usr/libexec/path_helper -s`",
    "BREW_PREFIX=$(brew --prefix)",
    'export PATH="$HOME/.local/bin:$PATH"',
    'export PYENV_ROOT="$HOME/.pyenv"',
    # not in the task's list, but as common
    'source "$NVM_DIR/nvm.sh"',
    'source "$NVM_DIR/nvm.sh" --no-use',
    'export NVM_DIR="$HOME/.nvm"',
    'eval "$(/opt/homebrew/bin/brew shellenv)"',
    'export PATH="$(brew --prefix)/opt/coreutils/libexec/gnubin:$PATH"',
    "source <(kubectl completion zsh)",
    "source ~/powerlevel10k/powerlevel10k.zsh-theme",
    "[[ ! -f ~/.p10k.zsh ]] || source ~/.p10k.zsh",
    "[ -f ~/.fzf.zsh ] && source ~/.fzf.zsh",
    "source $ZSH/oh-my-zsh.sh",
    "source '/opt/homebrew/share/zsh-autosuggestions/zsh-autosuggestions.zsh'",
    "zinit light zsh-users/zsh-autosuggestions",
    'eval "$(direnv hook zsh)"',
    'eval "$(rbenv init - zsh)"',
    'eval "$(mise activate zsh)"',
    "export GPG_TTY=$(tty)",
    "command -v brew >/dev/null 2>&1 || return",
    "if command -v pyenv >/dev/null; then",
    "p10k finalize",
    "bindkey -e",
    'case "$OSTYPE" in',
    'foo() { bar; baz "$1"; }',
    "function greet { whoami }",
    "(cd /tmp && make) >/dev/null 2>&1 &",
    "fi",
    "done",
    "}",
    "else",
    "  compinit -C",
    "curl -s \\",
    "\tcompinit\t-C",
    "",
    "   ",
]

# Lines that keep their structure and lose the rest: (line, exactly what must be shown).
SHAPED = [
    # from the task
    ('[ -f ~/.some_token_file ] && export NPM_TOKEN="$(<$HOME/.some_token_file)"',
     '[ -f … ] && export NPM_TOKEN="$(<…)"'),
    ('export FOO_API_KEY="$(security find-generic-password -a x -s y -w)"', 'export FOO_API_KEY="$(security …)"'),
    ('if [[ ! -x /usr/bin/locale ]] || [[ "$(locale LC_CTYPE)" == "UTF-8" ]]; then',
     'if [[ ! -x /usr/bin/locale ]] || [[ "$(locale …)" == "…" ]]; then'),
    ("alias ll='ls -la'", "alias ll='…'"),
    ("# any comment", "# …"),
    ("some-command arg   # trailing comment", "some-command arg   # …"),
    # what used to be tests/fixtures/mask/cases.json, with the results of the new rules
    ('export FOO_API_KEY="$(security find-generic-password -s xxx -w)"', 'export FOO_API_KEY="$(security …)"'),
    ('export NPM_TOKEN="$(cat ~/.npm_token)"', 'export NPM_TOKEN="$(cat …)"'),
    ('[ -f ~/.x ] && export OPENAI_API_KEY="$(<~/.x)"', '[ -f ~/.x ] && export OPENAI_API_KEY="$(<…)"'),
    ('export SECRET="pre$(op read op://vault/item)post"', 'export SECRET="…"'),
    ("typeset -gx AUTH_HEADER=$(pass show web", "typeset -gx AUTH_HEADER=$(pass …"),
    ("GH_TOKEN=ghp_short gh auth status", "GH_TOKEN=… gh auth …"),
    ("my_password='hunter2'", "my_password='…'"),
    ("HISTSIZE=100000", "HISTSIZE=…"),
    ("FOO=$(date +%s); export DB_PASSWORD=plain", "FOO=$(date …); export DB_PASSWORD=…"),
    ("  # export FOO_TOKEN=abc", "  # …"),
    ("#!/bin/zsh", "# …"),
    ("curl -H abcdefghijklmnopqrstuvwxyz0123 example", "curl -H … example"),
    ("echo abcdefghijklmnopqrstuvw", "echo …"),
    ("X=$(date); Y=plain; export Z_TOKEN=abc", "X=$(date); Y=…; export Z_TOKEN=…"),
    # one line per rule
    ("curl -fsSL https://example.com/install.sh | sh", "curl -fsSL https://… | sh"),
    ('curl "https://example.com/x"', 'curl "https://…"'),
    ("mysql -uroot -phunter2", "mysql -… -…"),
    ("tool --password=hunter2 db", "tool --password=… db"),
    ("tool --password hunter db", "tool --password … db"),
    ("mkdir -p build", "mkdir -p …"),
    (": ${API_TOKEN:=hunter2}", ": ${API_TOKEN:=…}"),
    ('source "${ZDOTDIR:-$HOME}/.zshrc"', 'source "${ZDOTDIR:-…}/.zshrc"'),
    ("tool <<< hunter2", "tool <<< …"),
    ("cat <<EOF > ~/.foo", "cat <<EOF …"),
    ("cat <<-'EOF'", "cat <<-'EOF'"),
    ("plugins=(git docker)", "plugins=(…)"),
    ("creds[github]=hunter2", "creds[…]=…"),
    ("export LANG=en_US.UTF-8", "export LANG=…"),
    ("export EDITOR=vim", "export EDITOR=…"),
    ("export SSH_AUTH_SOCK=~/.agent.sock", "export SSH_AUTH_SOCK=…"),
    ("API_KEY= tool run", "API_KEY= …"),
    ("IFS= read -r line", "IFS= read -r line"),
    ('  darwin*) eval "$(/opt/homebrew/bin/brew shellenv)" ;;', '  …) eval "$(/opt/homebrew/bin/brew shellenv)" ;;'),
    ('[ -s "$NVM_DIR/nvm.sh" ] && \\. "$NVM_DIR/nvm.sh"  # This loads nvm',
     '[ -s "$NVM_DIR/nvm.sh" ] && \\. "$NVM_DIR/nvm.sh"  # …'),
    ('export FOO_TOKEN="$(security find-generic-password \\', 'export FOO_TOKEN="$(security …'),
    ("for f in ~/.zsh/*.zsh; do source \"$f\"; done", 'for f in …; do source "$f"; done'),
    ("if (( $+commands[brew] )); then", "if (( … )); then"),
    ("[[ $x == abc ]]", "[[ $x == … ]]"),
    ("foo && hunter2 x; bar", "foo && …; bar"),
    ("if hunter2; then", "if …; then"),
    ("setopt HIST_IGNORE_DUPS", "setopt …"),
    ("bindkey '^R' history-incremental-search-backward", "bindkey '…' …"),
    ("ssh-add --apple-use-keychain ~/.ssh/id_ed25519", "ssh-add --apple-use-keychain …"),
    ("command -v python3 >/dev/null 2>&1 && alias python=python3",
     "command -v python3 >/dev/null 2>&1 && alias python=…"),
    ("echo 'machine x login y password hunter2' >> ~/.netrc", "echo '…' >> ~/.netrc"),
    ("tool 2>&1 >&2 &>/dev/null > out.log", "tool 2>&1 >&2 &>/dev/null > …"),
    # a whole line that is not a command
    ("-----BEGIN PRIVATE KEY-----", "…"),
    ("    password: hunter2", "    …"),
    ("\taws_secret_access_key = hunter2", "\t…"),
    ('  "apiKey": "hunter2",', "  …"),
    ("12", "…"),
    ("PROMPT\t$(starship prompt)", "…"),
    ("\texport\tFOO=bar", "\texport\tFOO=…"),
    # the 24-character limit of the old rules still holds, also for names made of words
    ('test -e "${HOME}/.iterm2_shell_integration.zsh" && source "${HOME}/.iterm2_shell_integration.zsh"',
     'test -e "…" && source "…"'),
    ("export HOMEBREW_NO_INSTALL_CLEANUP=1", "export …"),
    ("export HOMEBREW_NO_AUTO_UPDATE=1", "export HOMEBREW_NO_AUTO_UPDATE=…"),
]

# Lines where a secret is still shown, because it looks exactly like something the allow-list lets through.
# They are here so that the limits are written down and noticed when one of them is closed: (why, line, what shows).
KNOWN_GAPS = [
    ("a lower-case word as a bare argument", f"mytool connect {W}", W),
    ("lower-case words alone on a line (heredoc body, the middle of a quoted string)", f"correct horse {W}", W),
    ("a lower-case a/b pair", f"sqlplus scott/{W}", W),
    ("a value that is a path", f"export FOO=/{W}", W),
    ("a word after $", f"mytool ${W}", W),
    ("four letters after a dash", "mytool -synt", "synt"),
    ("a word after two dashes", f"mytool --{W}", W),
    ("a word used as heredoc delimiter", f"mytool <<{W}", W),
    ("a word list of a for loop", f"for x in {W}; do", W),
    ("an option that the credential list does not know", f"mytool --pin {W}", W),
    ("a lower-case word as a command in the middle of a line", f"mytool && {W}", W),
    ("a single-case token that ends in =", "mytool SYNTHWORD=", "SYNTHWORD"),
    ("a short name with a digit inside a path", "mytool /srv/hunter2", "hunter2"),
    ("a lower-case name with one number, 16 to 23 characters, inside a path", "mytool /srv/synthplainword12",
     "synthplainword12"),
    ("a secret used as a name", f"{W}=1", W),
]

# Lines that were once masked differently the second time (found by fuzzing while this was written).
ONCE_NOT_IDEMPOTENT = [
    "setenv NA<(E synthplainevalord",
    "$(in$${@)foo",
    "tool $($($($($($($${($($($($(" + S + "))))))esac)))))",
]

BASE_LINES = VERBATIM + [line for line, _ in SHAPED] + [line for _, line, _ in PROBE]
ALL_LINES = (BASE_LINES + [line for _, line, _ in HOSTILE] + [line for _, line, _ in KNOWN_GAPS]
             + ONCE_NOT_IDEMPOTENT)

# Generated-looking strings that are slipped into every position of every base line.
PLANTED = [
    (S, [S, "s3cr3t", "Zx9Qw7"]),
    ("SYNTH0KEY1FAKE2TEST3", ["SYNTH0KEY1FAKE2TEST3"]),
    ("deadbeef00cafe11deadbeef22cafe33", ["deadbeef00cafe11deadbeef22cafe33"]),
    ("synth1fake2word3x4y", ["synth1fake2word3x4y"]),
]

PIECES = [" ", " ", "\t", "\n", "\r", "\u00a0", "\u3000", "\u200b", "\uff1d", "\x00", E, "$(", ")", "$((", "))", "${",
          "}", "{", "$", "$$", '"', "'", "`", "\\", "=", "+=", "==", "[", "]", "[[", "]]", ";", ";;", "&&", "||", "|",
          "&", "<", ">", "<<", "<<<", "<(", ">&", "2>", "#", "-", "--", "/", "~", ":", ".", "@", "*", "?", "!", "%", ",",
          "export", "alias", "TOKEN", "API_KEY", "PATH", "foo", "bar", "if", "then", "fi", "case", "esac", "for", "in",
          "do", "done", "function", "echo", "eval", "source", "-p", "-Uz", "--password", "--shell", "key", "EOF",
          "$HOME", "$1", "a1", "0", "42", S, W]


def fuzz_lines(count, seed=20261210):
    rnd = random.Random(seed)
    for n in range(count):
        if n % 3:
            yield "".join(rnd.choice(PIECES) for _ in range(rnd.randint(1, 14)))
        else:  # a known line with a few pieces dropped into it
            line = rnd.choice(ALL_LINES)
            for _ in range(rnd.randint(1, 3)):
                at = rnd.randint(0, len(line))
                line = line[:at] + rnd.choice(PIECES) + line[at + rnd.randint(0, 2):]
            yield line


class Boom:
    def __str__(self):
        raise RuntimeError("no text")


class AdversarialTest(unittest.TestCase):
    def check(self, cases):
        for label, line, forbidden in cases:
            out = mask.mask_line(line)
            for bit in forbidden:
                with self.subTest(label=label, line=line, shown=out):
                    self.assertNotIn(bit, out)

    def test_reviewer_probe(self):
        self.assertEqual(len(PROBE), 75)
        self.check(PROBE)

    def test_hostile(self):
        self.check(HOSTILE)

    def test_secret_literal_never_survives(self):
        for name in ("API_KEY", "GITHUB_TOKEN", "client_secret", "DB_PASSWORD", "PASSWD", "AWS_CREDENTIALS", "AUTH",
                     "MYSQL_PWD", "GITHUB_PAT", "SENTRY_DSN", "DATABASE_URL", "SLACK_WEBHOOK", "PLAIN", "x"):
            for value in ("s3cr3t", '"s3cr3t"', "'s3cr3t'", '"$(echo s3cr3t)"', '"a$(cmd s3cr3t)b"', "$(cmd)s3cr3t",
                          "`cmd s3cr3t`", "(s3cr3t)", "$'s3cr3t'", "s3cr3t$(cmd)", "${X:-s3cr3t}", "/a:s3cr3t"):
                for line in (f"export {name}={value}", f"{name}={value}", f"{name}={value} cmd", f"{name}+={value}"):
                    with self.subTest(line=line):
                        self.assertNotIn("s3cr3t", mask.mask_line(line))

    def test_no_long_runs_left(self):
        token = "ghp_" + "A1b2C3d4" * 5
        for line in (f"echo {token}", f"curl -u x:{token} host", f"FOO=$(cmd {token})", f"[ {token} ]",
                     f"source /opt/{token}/x", f"{token} run", f"tool --{token.lower()}", f"tool ${token}"):
            with self.subTest(line=line):
                out = mask.mask_line(line)
                self.assertIsNone(re.search(r"[A-Za-z0-9_\-]{24,}", out))
                self.assertNotIn(token, out)

    def test_planted_in_every_position(self):
        """A generated-looking string is never shown, wherever it is dropped into a line that is otherwise readable."""
        for line in BASE_LINES:
            for planted, tells in PLANTED:
                for at in range(len(line) + 1):
                    out = mask.mask_line(line[:at] + planted + line[at:])
                    for tell in tells:
                        if tell in out:
                            self.fail(f"{tell!r} shown: {line[:at] + planted + line[at:]!r} -> {out!r}")

    def test_known_gaps_are_still_open(self):
        """Not a wish: these secrets ARE shown (see KNOWN_GAPS). When a rule closes one, this fails; move that case
        to HOSTILE then."""
        closed = [why for why, line, shown in KNOWN_GAPS if shown not in mask.mask_line(line)]
        self.assertEqual(closed, [])


class ReadableTest(unittest.TestCase):
    def test_verbatim(self):
        for line in VERBATIM:
            with self.subTest(line=line):
                self.assertEqual(mask.mask_line(line), line)

    def test_shaped(self):
        for line, expected in SHAPED:
            with self.subTest(line=line):
                self.assertEqual(mask.mask_line(line), expected)

    def test_design_examples(self):
        # The two examples written into docs/DESIGN.md, privacy rule 2.
        self.assertEqual(mask.mask_line('export FOO_API_KEY="$(security find-generic-password -s xxx -w)"'),
                         'export FOO_API_KEY="$(security …)"')
        self.assertEqual(mask.mask_line('export NPM_TOKEN="$(cat ~/.npm_token)"'), 'export NPM_TOKEN="$(cat …)"')

    def test_later_assignment_on_the_same_line_is_masked(self):
        out = mask.mask_line("X=$(date); Y=plain; export Z_TOKEN=abc")
        self.assertEqual(out, "X=$(date); Y=…; export Z_TOKEN=…")

    def test_is_secret_name(self):
        for name in ("OPENAI_API_KEY", "npm_token", "MYSQL_PWD", "DB_PASS", "GITHUB_PAT", "github_pat", "SENTRY_DSN",
                     "DATABASE_URL", "SLACK_WEBHOOK", "SSH_AUTH_SOCK", "AWS_CREDENTIALS"):
            self.assertTrue(mask.is_secret_name(name), name)
        for name in ("PATH", "MANPATH", "BREW_PREFIX", "PYENV_ROOT", "EDITOR", "", None):
            self.assertFalse(mask.is_secret_name(name), name)

    def test_a_line_is_either_unchanged_or_marked(self):
        """Callers decide "was something hidden?" by looking for "…": nothing may be dropped without it."""
        for line in ALL_LINES:
            if "\n" in line:
                continue
            with self.subTest(line=line):
                out = mask.mask_line(line)
                self.assertTrue(out == line or E in out, out)
        for line in VERBATIM:
            self.assertNotIn(E, mask.mask_line(line))


class PropertyTest(unittest.TestCase):
    def test_none_and_non_string(self):
        self.assertEqual(mask.mask_line(None), "")
        self.assertEqual(mask.mask_line(""), "")
        self.assertEqual(mask.mask_line("\n"), "")
        for value in (12, 3.5, True, b"export TOKEN=x", ["export", "TOKEN=x"], {"a": 1}, object(), Boom(),
                      "\ud800", "\udfff=\ud800", "\x00", "\\", "'", '"', "`", "$", "$(", "${", "<<", "<<<", ">", "&",
                      "#", "=", "a=", "=a", "-", "--", "(", ")", "{", "}", "[[", "]]", E, "\n\n\n", " \t\r"):
            with self.subTest(value=repr(value)):
                self.assertIsInstance(mask.mask_line(value), str)

    def test_parser_does_not_raise(self):
        """mask_line() turns any exception into "…" on purpose, which would also hide a bug in the parser: so the
        parser is called directly here."""
        for line in list(fuzz_lines(20000)) + ALL_LINES:
            for part in line.split("\n"):
                try:
                    self.assertIsInstance(mask._line(part), str)
                except Exception as e:  # noqa: BLE001 - the point is to name the input
                    self.fail(f"{type(e).__name__}: {e} on {part!r}")

    def test_idempotent(self):
        for line in list(fuzz_lines(20000)) + ALL_LINES:
            once = mask.mask_line(line)
            twice = mask.mask_line(once)
            if twice != once:
                self.fail(f"not idempotent: {line!r} -> {once!r} -> {twice!r}")

    def test_output_is_not_much_longer(self):
        """Hiding never adds text, except that a comment becomes "# …" (at most two characters more per line)."""
        for line in list(fuzz_lines(20000)) + ALL_LINES:
            out = mask.mask_line(line)
            limit = len(line) + 2 * (line.count("\n") + 1)
            if len(out) > limit:
                self.fail(f"{len(line)} -> {len(out)} characters: {line!r} -> {out!r}")

    def test_fuzz_never_shows_the_generated_secret_or_a_long_run(self):
        for line in fuzz_lines(20000):
            out = mask.mask_line(line)
            for tell in (S, "s3cr3t", "Zx9Qw7"):
                if tell in out:
                    self.fail(f"{tell!r} shown: {line!r} -> {out!r}")
            if mask.LONG_RUN.search(out):
                self.fail(f"24 or more characters in a row: {line!r} -> {out!r}")

    def test_fuzz_unchanged_or_marked(self):
        for line in fuzz_lines(20000):
            out = mask.mask_line(line)
            if E not in out and out != line.rstrip("\n"):
                self.fail(f"changed without a mark: {line!r} -> {out!r}")

    def test_long_and_deep_input(self):
        for line in ("$(" * 50000, '"$(' * 30000, "a" * 200000, "x=" + "'" * 100001, "{" * 50000 + "}" * 50000,
                     "${" * 50000, "`" * 100001, "\\" * 100001, "tool " + "-p x " * 40000, "<" * 100000,
                     ("tool " + S + " && ") * 20000, "( " * 50000, "a=(" * 30000, ";" * 100000, "#" * 100000):
            started = time.time()
            out = mask.mask_line(line)
            self.assertIsInstance(out, str)
            self.assertLessEqual(len(out), len(line) + 2)
            self.assertNotIn(S, out)
            self.assertLess(time.time() - started, 20, f"{line[:20]!r}... took too long")


if __name__ == "__main__":
    unittest.main()
