# 改法手册

每一节对应报告里的一个 `recipe` 代号，标题就是代号。每节五段：怎么认出来 / 原写法 / 改法 / 怎么验证 / 代价和不适用的情形。数字来自 `casebook.md` 那台机器的实测，你的机器上数字会不同，以 `scripts/spawn_audit.py shell` 量到的为准。

动手前先读 `safety.md`。每一节的改动都要先备份、一次只改一类、改完跑验证，不一致就恢复备份。下面「验证」里反复出现的三个命令：

- `zsh -n ~/.zshrc`：只查语法，不执行。没有输出、退出码 0 算对。
- `scripts/spawn_audit.py compare ~/.zshrc.bak-<日期> ~/.zshrc`：比较改前改后 shell 启动完的最终状态（PATH、变量、别名、函数、选项、按键、提示符、补全、umask、当前目录、`ulimit -a`、`zstyle`、`trap` 等），有终端和没终端两种方式各比一次。退出码 0 = 比较的这些项一致（没比的项输出里列出了）。第一次用之前先跑 `compare ~/.zshrc ~/.zshrc`，确认自己和自己比是一致的。配置把每次启动都会变的东西（比如时间戳）存进普通变量时，`compare` 会自己识别，单独列出「没法比较」的名字，不计入结论，这些变量自己的改动看不出来。
- `scripts/spawn_audit.py shell`：重新数进程，看那一行还在不在、总数降了多少。

改动只对之后启动的程序生效。终端开新窗口即可；桌面应用要重启后再确认（见 `safety.md`）。

## nvm-no-use

**怎么认出来**：报告里 `cause` 是 `nvm-auto-use`，指向 `source …/nvm.sh` 或 `. …/nvm.sh` 那一行，通常是整个启动里进程最多的一行（案例里 211 个中占 177 个）。加载 `nvm.sh` 时它默认会切到默认的 node 版本，这一步要起上百个进程。

**原写法**：

```zsh
[ -s "/opt/homebrew/opt/nvm/nvm.sh" ] && . "/opt/homebrew/opt/nvm/nvm.sh"
```

（用官方安装脚本装的，路径通常是 `$NVM_DIR/nvm.sh`，写法一样。）

**改法**：在那一行末尾加 `--no-use`。

```zsh
[ -s "/opt/homebrew/opt/nvm/nvm.sh" ] && . "/opt/homebrew/opt/nvm/nvm.sh" --no-use
```

**怎么验证**：
1. `zsh -n ~/.zshrc`。
2. `compare` 必须一致。重点看 PATH 和导出变量：如果 PATH 少了 `~/.nvm/versions/node/…/bin`，说明你的 node 原来是靠 nvm 自动切版本提供的，见下面「代价」。
3. `shell`：这一行不再出现，或只剩个位数。案例实测单独这一行从 159 个降到 0，完整启动从 211 降到 34。
4. 新开终端，`command -v node` 和改前指向同一个文件。

**代价和不适用的情形**：
- `nvm` 命令照常可用，只是开 shell 时不再自动切版本。
- 如果 node 就是靠 nvm 的默认版本提供的，改后新 shell 里找不到 node（或找到别的 node）。两个办法：用到时手动 `nvm use`；或者把那个版本的 bin 目录直接写进 PATH（不起进程）：`export PATH="$HOME/.nvm/versions/node/v<版本>/bin:$PATH"`，换默认版本时记得改这一行。
- 案例里 nvm 的 177 个进程是白花的：`~/.nvm` 下没装任何 node，默认别名指向不存在的版本，node 实际来自 fnm。先确认你的 node 来自哪里，再决定。

## pyenv-init-static

**怎么认出来**：`cause` 是 `pyenv-init`，指向 `eval "$(pyenv init …)"` 那一行。进程名主要是 `bash`，还有 `readlink`、`ps`、`mkdir`、`sort` 等（案例：21 个，其中 bash 15 个）。`pyenv init` 每次都要运行 pyenv 这个 bash 程序，只为了打印几行固定的代码。只有 `pyenv init -`（带 `-`）这一种写法会给出这个改法：`pyenv init --path` 打印的是另一段代码，换成 `pyenv init -` 的输出不等价，工具对它不给改法（原因列为「没认出来」）。

**原写法**：

```zsh
eval "$(pyenv init - --no-rehash)"
```

**改法**：只替换 `eval` 那一行，把它输出的那几行直接写在原处。下面是按 pyenv 2.6.27 在 zsh 下的输出整理的：

```zsh
path=("${PYENV_ROOT:-$HOME/.pyenv}/shims" "${(@)path:#${PYENV_ROOT:-$HOME/.pyenv}/shims}")
export PYENV_SHELL=zsh
[[ -r /opt/homebrew/opt/pyenv/completions/pyenv.zsh ]] && source /opt/homebrew/opt/pyenv/completions/pyenv.zsh
pyenv() {
  local command=${1:-}
  [ "$#" -gt 0 ] && shift
  case "$command" in
  rehash|shell)
    eval "$(pyenv "sh-$command" "$@")"
    ;;
  *)
    command pyenv "$command" "$@"
    ;;
  esac
}
```

第一行的作用和原输出一样：把垫片目录从 PATH 里原来的位置拿掉，再放到最前面。

`eval` 那一行**前面**如果有 `export PYENV_ROOT=…`、`export PATH="$PYENV_ROOT/bin:$PATH"` 这类行，保持不动，不要删也不要新加：`pyenv init -` 的输出里没有这两行，多写一行，`compare` 就会报 PATH 或导出变量不同。

你的 pyenv 版本或安装位置不同时，不要照抄：运行一次 `pyenv init - --no-rehash zsh`，看它的输出和上面有什么不同，以它为准（补全文件的路径最常不同；输出里的路径是写死的绝对路径，上面换成了等价的变量写法）。

**怎么验证**：
1. `zsh -n ~/.zshrc`。
2. `compare` 必须一致。案例里改前改后逐项一致（案例的配置在 `eval` 前面原本就有设置 `PYENV_ROOT` 的两行，没有动）。
3. `shell`：这一行的进程归零。案例从 34 降到 13。
4. 新开终端，`pyenv version`、`pyenv shell <版本>` 都正常。

**代价和不适用的情形**：
- pyenv 升级后输出可能变化，要重新对照一次。装了快速入口的话，它的对照测试（`check.py`）会顺带比较 `pyenv init` 的输出有没有变。
- 和原写法唯一的行为差别：PATH 以 `:` 结尾时，原写法会去掉末尾的空项，静态写法保留。
- 案例原写法带 `--no-rehash`。如果你的原写法没带，原来每次启动会顺带 `pyenv rehash` 一次，静态写法没有这一步；装了带命令行入口的包后找不到命令时，手动跑一次 `pyenv rehash`。
- 用了 pyenv-virtualenv 等插件的，它们的 init 行要另外看，这里没覆盖。

## cache-init

**怎么认出来**：`cause` 是 `tool-init-eval`，指向 `eval "$(X init zsh)"` 这类行（案例里是 zoxide）。每次启动都运行一次工具、生成一段同样的代码。案例里 zoxide 1 个进程。

**原写法**：

```zsh
eval "$(zoxide init zsh)"
```

**改法**：把输出存成文件，工具或相关环境变量变了才重新生成，平时直接 `source`。以 zoxide 为例：

```zsh
if (( $+commands[zoxide] )); then
    _zo_init=${XDG_CACHE_HOME:-$HOME/.cache}/zoxide-init.zsh
    _zo_key="# ${commands[zoxide]:A} ${_ZO_ECHO-} ${_ZO_RESOLVE_SYMLINKS-}"
    _zo_head=
    [[ -r $_zo_init ]] && IFS= read -r _zo_head < $_zo_init
    if [[ $_zo_head != "$_zo_key" ]]; then
        mkdir -p ${_zo_init:h} && { print -r -- "$_zo_key"; zoxide init zsh } >| $_zo_init.$$ && mv -f $_zo_init.$$ $_zo_init
    fi
    [[ -r $_zo_init ]] && source $_zo_init
    unset _zo_init _zo_key _zo_head
fi
```

要点：
- 第一行（校验行）记「工具的实际路径」+「会影响输出的环境变量」。`${commands[zoxide]:A}` 由 shell 自己解析符号链接，不起进程；Homebrew 装的工具解析出来的路径里带版本号，升级后校验行自然变化。
- 哪些环境变量影响输出，要实测：设不同的值各生成一次，比较输出的哈希。案例实测 zoxide 的输出随 `_ZO_ECHO`、`_ZO_RESOLVE_SYMLINKS` 变，不随 `_ZO_DATA_DIR` 变。换别的工具要自己重新量，不能照抄这两个变量名。
- 先写临时文件（`.$$` 后缀）再改名，两个 shell 同时启动也不会读到写了一半的文件。

**怎么验证**：
1. `zsh -n ~/.zshrc`。
2. `compare` 必须一致（有终端、没终端都是）。
3. `shell`：这一行的进程归零（第一次启动会生成缓存，多 1 个，第二次起为 0）。
4. 看缓存文件第一行是否就是你预期的校验行。

**代价和不适用的情形**：
- 工具装的位置如果路径里不带版本号（比如 `~/.cargo/bin/zoxide`），升级后校验行不变，缓存不会更新；升级后手动删掉缓存文件。
- 取凭据的命令（`op signin`、`aws … export-credentials`、`vault …` 这类）不能缓存：等于把凭据明文落盘。每个 shell 各起一份的东西（`ssh-agent -s`、`keychain`、`docker-machine env`）也不能：缓存的是上一个 shell 的状态。工具只把 `init` / `hook` / `completion` / `shellenv` / `activate` 这几种写法归到这一类，前两种分别归到 `secret-fetch` 和 `per-shell-init`，拿不准的不给改法。
- 输出里有每个 shell 都不同的东西（进程号、临时目录、随机值）的，不能缓存。判断办法：连续生成两次，比较哈希，不一样就别做。`fnm env` 就属于这种，见文末。
- 收益小：每个工具 1～2 个进程。案例里只对 zoxide 做了，省 1 个。

## tty-gate

**怎么认出来**：`cause` 是 `prompt-only`，指向提示符（starship 等）、语法高亮、fzf 按键绑定这类行，并且在 `notty`（应用起的、没有终端的 shell）里也带出了进程。案例里三项在没终端的 shell 里共 6 个。如果这一行只在 `tty` 里带出进程，说明已经只在终端里加载，`recipe` 为空，不用动。

**原写法**：

```zsh
eval "$(starship init zsh)"
source /opt/homebrew/share/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh
source <(fzf --zsh)
```

**改法**：只在有终端时加载。

```zsh
[[ -n $TTY ]] && eval "$(starship init zsh)"
[[ -n $TTY ]] && source /opt/homebrew/share/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh
[[ -n $TTY ]] && source <(fzf --zsh)
```

原来是多分支的 `if` 时，在最前面加一个空分支：

```zsh
if [[ -z $TTY ]]; then :
elif [[ -f ~/.fzf.zsh ]]; then
    source ~/.fzf.zsh
else
    source <(fzf --zsh)
fi
```

判断有没有终端必须用 `[[ -n $TTY ]]`，不能用 `[[ -o zle ]]`：没有终端时 zle 选项也是开的（zsh 5.9 实测，依据见 `casebook.md`）。

**怎么验证**：
1. `zsh -n ~/.zshrc`。
2. `compare`：**有终端那一组必须一致**；没终端那一组会有差异，这是预期的。逐条看差异是否都来自被跳过的那几行：提示符、按键绑定、行编辑器部件、钩子函数，以及这些工具自己导出的变量。出现别的差异就恢复备份。**PATH 不同不算预期**：被门控的那一行（比如 `.fzf.zsh`）可能同时把工具的目录加进了 PATH，门控以后没有终端的 shell 里就少了这个目录，依赖它的程序会找不到工具；这一处门控要撤回，那一行不能只在终端里加载。
3. `shell`：`notty` 总数下降（案例少 6 个），`tty` 总数不变。

**代价和不适用的情形**：
- 没有终端的 shell 里不再有提示符、高亮和这些按键（本来也用不上）。
- 如果有脚本在 `zsh -ic` 里依赖这些工具导出的变量或函数，会受影响。`compare` 的差异列表能看出来。
- 被门控的那一行如果除了提示符、按键之外还改了 PATH（`.fzf.zsh` 会把 fzf 的目录加进 PATH），没有终端的 shell 里这个目录就没了。这种行不适合整行门控，见上面「怎么验证」第 2 条。

## read-builtin

**怎么认出来**：`cause` 是 `cat-file`，指向 `$(cat 文件)` 那一行。案例里这一行起的不是 `cat` 而是 `bat`：`cat` 被别名成了更重的 `bat`，别名在 `.zshrc` 里同样生效。

**原写法**：

```zsh
[ -f ~/.some_file ] && export FOO="$(cat ~/.some_file)"
```

**改法**：

```zsh
[ -f ~/.some_file ] && export FOO="$(<$HOME/.some_file)"
```

`$(<文件)` 由 zsh 自己读文件，不起进程，也不受 `cat` 的别名影响。末尾换行同样会被去掉。

变量名像密钥的行（比如从文件里读一个令牌）改法一样：它不缓存任何东西，读的还是同一个文件。这种行在工具输出里是遮盖过的（`export FOO_TOKEN="$(cat …)"`），由你自己打开文件改，不要让 agent 去读原文。

**怎么验证**：
1. `zsh -n ~/.zshrc`。
2. `compare` 必须一致（变量值只比哈希，不显示）。
3. `shell`：这一行归零。

**代价和不适用的情形**：
- 只适合整个读一个文件。用了 `cat` 的选项（如 `cat -n`）或拼接多个文件的，不能这样换。
- 这是 zsh（以及 bash）的写法，`sh` 脚本里不能用。
- 文件不存在时两种写法都失败、变量都是空的，但报错文字不同（一个来自 zsh，一个来自 `cat`）。`compare` 是在文件存在的情况下比的；原来有 `[ -f 文件 ] &&` 保护的保留它。

## pyenv-fast

**怎么认出来**：报告的 `shims` 段里有 `python3` 一项，`manager` 是 `pyenv`、`active` 为真，`procs` 几十个（案例 84 个、约 430 毫秒），而 `direct` 是 1 个、约 30 毫秒。或者 `hooks` 段里有 `via_shim` 为真、来源是插件的钩子。

适用于你改不了调用方的情况：别人维护的插件、组织统一下发的脚本、第三方工具里写死的 `python3`。自己的钩子优先用下一节。

**原写法**：PATH 上 `python3`（以及 `python`、`python3.12` 等）最先命中 `~/.pyenv/shims/` 下的垫片，每次调用都经 `pyenv exec`。

**改法**：在垫片目录前面放一个快速入口。它只用 bash 内建命令按 pyenv 的规则选版本（`PYENV_VERSION` → 当前目录往上找 `.python-version` → 全局版本文件；支持 `3`、`3.12` 这样的前缀），然后直接运行解释器。遇到 `system`、多个版本、`PYENV_DIR`、`PYENV_DEBUG`、`-m pip`、版本没装、名字不认识、选中的版本里没有要的 `python3.X` 等情况，一律交回真垫片。

1. 运行 `assets/pyenv-fast/install.sh`（装到 `~/.local/pyenv-fast`，它不改你的配置文件，只打印要加的那一行，并列出它留下的全部文件）。它把 pyenv 的根目录记在 `~/.local/pyenv-fast/pyenv-root` 里：`PYENV_ROOT` 不在默认位置、调用方的环境里又没有这个变量时，入口靠它找到 pyenv。pyenv 换了位置要重新运行 `install.sh`。
2. 在 `~/.zshrc` 里 **pyenv 那几行之后**加一行（必须在后面，否则 pyenv 会把垫片目录又排到它前面）：

```zsh
export PATH="$HOME/.local/pyenv-fast/bin:$PATH"
```

3. 跑对照测试（跑安装目录里的这一份；工具目录 `assets/` 里那份旁边没有入口，会直接拒绝运行）：

```sh
/usr/bin/python3 ~/.local/pyenv-fast/check.py
```

**怎么验证**：
1. `check.py` 逐例比较快速入口和真垫片的退出码与输出，全部一致、退出码 0 才算对。案例 65 个用例全部一致；开销从 84 个进程 / 432 毫秒降到 1 个 / 34 毫秒。它还会点名「垫片目录里有、快速入口里没有链接」的解释器名字。
2. 新开终端，`whence -a python3` 第一项是 `~/.local/pyenv-fast/bin/python3`。`compare` 这一项的预期退出码是 2：两种启动方式都只有 PATH 一项不同，而且只「多了 1 个」——你加的那个目录；出现别的差异就不是预期的。
3. **确认调用方实际用的名字**。插件常按 `python3.13 → python3.12 → …` 的顺序找，用到的可能是 `python3.12` 而不是 `python3`。对每个实际用到的名字跑 `whence -a <名字>`，第一项都应在 `~/.local/pyenv-fast/bin/` 下。案例里漏了这一步，插件钩子仍是每次约 127 个；补上链接后降到 4 个。
4. 重启用到它的桌面应用（见 `safety.md`），再用 `scripts/spawn_audit.py shims`、`hooks` 或 `watch` 看实际开销。不同应用拼 PATH 的方式不同（案例里一个菜单栏应用的会话里，`python3` 解析到的是 `/usr/bin/python3`），每个场景单独确认。

**代价和不适用的情形**：
- 多一个要维护的脚本。pyenv 升级或 `pyenv install` 新版本后必须再跑一次 `check.py`，有新的解释器名字就补链接。
- 给 Python 进程的环境比真垫片少：真垫片运行时，PATH 里还有 pyenv 自己的 `libexec` 和 `plugins/*/bin` 目录，环境里还有 `PYENV_DIR`、`PYENV_HOOK_PATH`；快速入口直接运行解释器，这些都没有。程序在 Python 里再调 `pyenv` 的子命令、或读这几个变量时，看到的环境和原来不同。`check.py` 只比较 PATH 的第一项和 `PYENV_VERSION`，看不出这个差别，要看自己的程序有没有用到它们。
- `pyenv uninstall` 某个版本后，它独有的名字（比如 `python3.9`）在快速入口目录里的链接就失效了：调用时会退回 PATH 上后面的同名程序，找不到则报 `command not found`（退出码 127）。`install.sh` 和 `check.py` 都会点名这些链接，不需要就删掉。
- 只覆盖 pyenv 的常见用法，特殊情况全部交回真垫片，交回时开销和原来一样。
- 运行 `check.py` 本身别用裸 `python3`。
- 撤销：删掉 rc 里那一行，重启应用；没有别的东西引用这个目录。

## hook-absolute-interpreter

**怎么认出来**：报告的 `hooks` 段里，来源是你自己的 `~/.claude/settings.json`（不是插件，也不是仓库里共享的 `.claude/settings.json`，那是别人维护的文件），`interpreter` 是 `python3` 这类裸名字，`via_shim` 为真，`est_procs` 几十个。Claude Code 每次调用工具都会触发钩子，所以这里的开销乘的是工具调用次数。注意 `est_procs` 是按登录 shell 的 PATH 推算的，应用里实际的 PATH 可能不同。

**原写法**（`~/.claude/settings.json` 的 `hooks` 里）：

```json
{"type": "command", "command": "python3 ~/.claude/hooks/my_hook.py"}
```

**改法**：写解释器的绝对路径；为了换机器、删版本后还能用，解释器不存在时退回原名字。

```json
{"type": "command", "command": "py=\"$HOME/.pyenv/versions/3.12.2/bin/python3\"; [ -x \"$py\" ] || py=python3; exec \"$py\" \"$HOME/.claude/hooks/my_hook.py\""}
```

或者放进一个包装脚本，钩子命令只写这个脚本的路径：

```bash
#!/bin/bash
py="$HOME/.pyenv/versions/3.12.2/bin/python3"
[ -x "$py" ] || py=python3
exec "$py" "$HOME/.claude/hooks/my_hook.py" "$@"
```

`3.12.2` 换成你实际装的版本（`ls ~/.pyenv/versions` 可以看到）。钩子只用标准库的，也可以写系统自带的 `/usr/bin/python3`；`scripts/spawn_audit.py hooks` 会量出它在你机器上的实际开销。

**怎么验证**：
1. 改完 `settings.json` 后确认它仍是合法 JSON。
2. `scripts/spawn_audit.py hooks`：这一项 `via_shim` 变为假。写的那个版本不存在时命令会退回裸 `python3`，工具如实报 `via_shim` 为真——那是路径写错了，不是工具看错了。
3. 手动触发一次钩子对应的工具调用，确认钩子行为照旧。
4. 绕过垫片直接调解释器，案例实测是 1 个进程、约 30 毫秒（垫片是约 84 个、约 430 毫秒）。

**代价和不适用的情形**：
- 换机器或换 Python 版本时要改路径；路径失效时会退回裸 `python3`，又变慢但不会坏。
- 写死解释器以后，项目自己的 `.python-version` 对这个钩子不再起作用：钩子在项目目录里运行时，垫片原来会按项目选的版本（装的包也不同）挑解释器，现在固定用写死的那一个。钩子要用项目选的版本的，不要用这一改法。
- **别人维护的插件、组织统一下发的钩子不要改**，改了也会被更新覆盖。用上一节的快速入口。

## 不建议动的

报告里这四类 `cause` 的 `recipe` 为空，不是漏了，是有意不动。

**secret-fetch（启动时读密钥）**：例如 `export FOO_API_KEY="$(security find-generic-password … -w)"`，每次 1 个进程。能省掉它的办法只有两种，都不行：缓存到磁盘——密钥就以明文落在文件里，违反安全规则；改成用到时才读——桌面应用起 `zsh -ilc` 抓环境变量时就拿不到它，依赖它的功能会坏。1 个进程的代价远小于这两种风险。

**per-shell-init（每个 shell 必须各跑一次）**：例如 `eval "$(fnm env --use-on-cd --shell zsh)"`，每次 1 个进程。它的输出里有给这个 shell 单独建的版本目录，每个 shell 都不一样。缓存或写死后多个 shell 会共用一个目录，按目录自动切换 node 版本的功能会失效或互相干扰。

**system-file（`/etc` 下的系统文件）**：例如 `/etc/zprofile` 里的 path_helper、`/etc/zshrc` 里设置 locale 的那一行，各 1 个进程。系统升级会覆盖这些文件，改了也留不住；而且它们影响所有用户，不归个人配置管。

**self-fork（shell 自己分出的子 shell）**：例如 compinit 内部分出的一次子 shell，进程名是 `zsh`。它没有运行新程序，安全软件要检查的东西很少；compinit 这一个去掉要连带跳过一批补全，牵动的配置远比省下的多。

另外，终端窗口里的提示符、语法高亮、fzf 已经用 `tty-gate` 限定在有终端时加载的，在 `tty` 里还会带出进程（案例里共 6 个），报告不把它们列为待办：继续缓存最多再省 2 个，而提示符工具每画一次提示符本来就要起进程。
