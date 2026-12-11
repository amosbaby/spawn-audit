# spawn-audit 设计与接口约定

## 这是什么

一台 Mac 上，日常操作每起一个新进程，安全软件就要检查一次。有些配置会让一个看似很小的动作带出几十到上百个进程
（开一个 shell 211 个、调一次 `python3` 84 个），机器因此变卡、风扇转。spawn-audit 把「数清楚 → 定位到具体那一行 →
给等价改法 → 验证改前改后行为一致 → 出报告」这套流程固化下来，团队里任何人都能在自己机器上跑。

形态：一个 Claude Code skill（`SKILL.md` 引导 agent 一步步带用户做）+ 一个只用标准库的 Python 命令行（不用 agent 也能跑）。

不做的事：不改、不关、不绕过安全软件，不建议加排除项；工具本身不改用户任何文件，改动由人或 agent 按 skill 的步骤、
先备份、经用户同意后做。

## 目录

```
spawn-audit/
├── SKILL.md                      # 引导 agent 一步步带用户做
├── README.md                     # 给人看的说明
├── docs/DESIGN.md                # 本文件
├── scripts/
│   ├── spawn_audit.py            # 命令行入口，接好全部子命令
│   └── sa/
│       ├── __init__.py           # VERSION
│       ├── catalog.py            # cause / recipe 代号和中文说明，唯一来源
│       ├── schema.py             # validate(snapshot) / validate_section(name, value)
│       ├── secretfiles.py        # 按文件名拒绝打开的名单，唯一来源
│       ├── proctrack.py          # 进程跟踪（libproc）
│       ├── mask.py               # 配置行遮盖
│       ├── shellstart.py         # shell 启动计数 + 归因到行
│       ├── statecmp.py           # 改前改后最终状态对比
│       ├── shims.py              # 垫片开销；登录 shell 的 PATH；哪些目录里的程序可以运行
│       ├── hooks.py              # Claude Code 钩子静态扫描
│       ├── watch.py              # 后台谁在起进程
│       └── report.py             # 快照 JSON → 单文件 HTML
├── assets/pyenv-fast/            # python3（快速入口）、check.py（和真垫片逐例对照）、install.sh（装到
│                                 #   ~/.local/pyenv-fast，只打印要加进 rc 的那一行，不改 rc）
├── references/
│   ├── casebook.md               # 这套流程的来历：一次完整排查的梳理（去掉个人信息）
│   ├── recipes.md                # 原因 → 等价改法 → 怎么验证 → 代价
│   └── safety.md                 # 隐私与安全规则
├── examples/                     # 示例报告（数字取自 casebook 的案例）
└── tests/                        # test_<模块>.py，夹具放 tests/fixtures/<模块>/
```

测试只用标准库 `unittest`，每个测试文件开头把 `<仓库根>/scripts` 加进 `sys.path`，然后 `from sa import …`。
整套测试的跑法（在仓库根目录）：`/usr/bin/python3 -m unittest discover -s tests -v`。只能在 macOS 上跑：
测试里有真的起 shell、读 libproc 的部分，没有 libproc 或 `/bin/zsh` 行为不同的系统上这些测试不会跳过，会直接失败。
名字带 `Live` 的测试类可能读本机的配置、垫片、钩子或进程表（`~/.zshrc`、`~/.zshenv`、本机的 pyenv 等），本机没有 `~/.zshrc` 时
用 `skipTest` 明说；没带 `Live` 的测试类不读本机的配置。它们里有一部分会用合成的文件起真的进程（比如 `LoginPathTest`、
`FastPathTest`、`SignalCleanupTest`），用的是临时的家目录，不碰本机配置。

改代号或快照形状时，`catalog.py`、`schema.py`、`report.py` 和本文件一起改；`references/recipes.md` 里
`hook-absolute-interpreter` 一节的代码块和 `tests/fixtures/hooks/recipes/` 逐字对应，改一处要同步另一处（有测试守着）。

运行环境：macOS，zsh。解释器用 `/usr/bin/python3`（3.9），代码必须兼容 3.9，只用标准库。入口文件第一行
`#!/usr/bin/python3`。不要用裸 `python3`（可能是垫片，一次 84 个进程）。子进程一律传参数列表，不拼 shell 字符串。

## 模块接口

每个测量模块提供两个函数，入口只调这两个：

```python
def collect(**opts) -> dict      # 返回下面「快照」里自己那一段
def render_text(section) -> str  # 终端里给人看的中文文本
```

`report.py` 提供 `render(snapshots: list, title: str = None) -> str`，返回完整 HTML 字符串；还有 `todo_summary(snapshot) -> dict`：
待办只在这里数一次（`recipes` 改法代号、`places` 涉及几处、`unknown` 没认出原因的进程数，另有两边都照说的 `head` / `note` 两句话），
终端的「结论」和报告首屏都用它。`outside_rc` 的行不算待办。

`proctrack.py`：`pids()`、`info(pid)`、`argv(pid)`、`pgid(pid)`、`start_time(pid)` 和
`follow(root, max_secs, known, is_done, settle)`：跟着一个进程和它的所有后代，返回 `seen`（`seen[pid] = {"name", "ppid", "t", "start"}`，
`start` 是进程被创建的时刻，读不到时为 `None`）、一共跟了多久、主进程用时、是否超时、主进程退出后还在跑的进程数。
`shellstart.py`（主要用户）、`shims.py`、`watch.py` 直接 import 它。

`secretfiles.py` 是「按文件名拒绝打开」的唯一名单：`is_secret_file(path)`（密钥类文件，谁都不读）和
`is_shell_file(path)`（`lines` 只肯显示的文件类型。链接的名字本身是 zsh 读的启动文件名——`.zshenv`、`.zprofile`、`.zshrc`、`.zlogin`、`.zlogout`——
时不管它指向什么名字都接受，因为 zsh 自己就会把它当启动文件读；其它名字的链接，名字和指向的文件名都要像 shell 文件；两个名字里任何一个在密钥名单上都拒）。

## 命令行

```
spawn_audit.py shell   [--rc FILE] [--label TEXT] [--json FILE]      # 两种启动方式各数一遍并归因到行
spawn_audit.py compare OLD_RC [NEW_RC]                               # 两份 rc 的最终状态逐项对比（退出码 0=比较的这些项一致）
spawn_audit.py shims   [--json FILE]
spawn_audit.py hooks   [--json FILE]
spawn_audit.py watch   --secs N [--root PID] [--json FILE]
spawn_audit.py doctor  [--out DIR] [--label TEXT] [--watch-secs N] [--no-open]   # 全套：写 DIR/snapshot-<时间>.json 和 DIR/report.html，打开报告，打印下一步
spawn_audit.py report  A.json [B.json ...] -o report.html [--title T] [--no-open]  # 多份快照按给的顺序排成时间线，写完打开
spawn_audit.py lines   FILE 首行 [末行]                                # 遮盖后看配置文件的几行（一次最多 80 行）
```

子命令的 `--json` 写的是完整快照（带 `machine`），`report` 能直接用。退出码：0 正常；`compare` 用 1（只有 `notty` 不同）和
2（`tty` 不同）；3 模块未安装；4 测量没做完；64 参数错误；130 被 Ctrl-C 中断，143 / 129 被 SIGTERM / SIGHUP 终止（128 加信号号；三种都一样：起的 shell 和它们的
子进程都会被结束，临时目录删掉）。

退出码 4 的几种情况，都会说明原因，不拿半截数字当结果：
- `shell` / `doctor`：某种启动方式在限定时间内没有结束。快照和报告照写，那种方式带 `incomplete: true`，报告第一句就是「这次没量完」。
- `shell` / `doctor`：某种启动方式没有走到 `.zshrc`（包装的 `.zshrc` 一直没写出「读了哪个 rc」的记录：某个启动文件里有 `exit` / `exec`，
  或者以别的办法把启动从包装手里拿走）。同样带 `incomplete: true`，另加 `rc_not_reached: true`，说的是「没有走到 .zshrc」而不是「卡住」。
- `compare`：某一边的 shell 超时，或者探针的输出没送回来（多半是配置里有 `exit` / `exec`，shell 没等探针运行就退出了）；探针跑了但包装的 `.zshrc` 没留下标记（`.zshenv` 里有 `setopt no_rcs` 这类让 zsh 不再读后面文件的设置，要比较的文件根本没被读到），原因写「没有走到 .zshrc」，不输出任何差异；探针输出缺了某一段；没给第二个参数而 `~/.zshrc` 不存在。
- `shims` / `hooks`：拿不到登录 shell 的 PATH（见下）。`doctor` 里某一步出错时跳过它继续，快照和报告照写，最后以 4 退出，并说明出错的那部分没有结论。（模块没装是另一回事：跳过，不影响退出码。模块存在但坏了——里面有语法错误、它要的东西导入不了、缺它该有的函数——算出错，不算没装：子命令退出 4，`doctor` 记成「出错」并最后退出 4。）
- 找不到文件、模块出错；测量结果（`--json`、`--out`、`doctor` 的快照）写不出去：一行说明，不打 traceback，路径里的家目录写成 `~`；
  `doctor` 开跑前先确认 `--out` 目录能写，写不了就一项都不测。`report -o` 写不了（指到目录、目录只读）是参数错误，退出 64。
`lines` 遇到密钥类文件或不是 shell 配置的文件，直接拒绝（64），不打开。

`doctor` 和 `report` 在报告确实写成功之后，用 `/usr/bin/open <报告的绝对路径>` 在系统默认浏览器里打开它（只支持 macOS；不用 `webbrowser`，不等浏览器退出），
并多打一行「已用默认浏览器打开报告」。`--no-open` 或环境变量 `SPAWN_AUDIT_NO_OPEN=1`（空和 `0` 不算）关掉，关掉时输出照旧、仍然打印报告路径。
没写出报告（出错、没有可读的快照、模块没装）不打开。打开失败（`open` 不存在、退出码非 0、超时）不改变退出码，只在 stderr 打一行，带报告路径。
真正起浏览器的只有 `spawn_audit.open_report(path)`，测试把它换掉；测试入口都设了 `SPAWN_AUDIT_NO_OPEN=1`。

`--out` 默认 `./spawn-audit-out`。`doctor` 的 `--watch-secs` 默认 0（不看后台）。某个模块不存在时（只有「这个模块文件不存在」才算），对应子命令提示「未安装」
并以退出码 3 结束，`doctor` 跳过它继续。

## 快照 JSON（schema 1）

```json
{
  "schema": 1,
  "tool_version": "0.1.0",
  "created_at": "2026-12-10T00:12:00+08:00",
  "label": "现在",
  "machine": {"os": "macOS 27.2", "arch": "arm64", "cores": 8, "mem_gb": 16, "zsh": "5.9"},
  "shell_start": {
    "rc": "~/.zshrc",
    "modes": [
      {
        "mode": "notty",
        "total": 5,
        "secs": 0.19,
        "by_name": {"path_helper": 1, "locale": 1, "zsh": 1, "fnm": 1, "security": 1},
        "by_line": [
          {"file": "~/.zshrc", "line": 124, "text": "eval \"$(fnm env --use-on-cd --shell zsh)\"",
           "procs": {"fnm": 1}, "count": 1, "cause": "per-shell-init", "recipe": null},
          {"file": "~/.zshrc", "line": 71, "text": "autoload -Uz compinit && compinit",
           "procs": {"zsh": 1}, "count": 1, "cause": "self-fork", "recipe": null},
          {"file": "~/.zshrc", "line": 209, "text": "export FOO_API_KEY=\"$(security …)\"",
           "procs": {"security": 1}, "count": 1, "cause": "secret-fetch", "recipe": null},
          {"file": "/etc/zprofile", "line": 11, "text": "eval `/usr/libexec/path_helper -s`",
           "procs": {"path_helper": 1}, "count": 1, "cause": "system-file", "recipe": null},
          {"file": "/etc/zshrc", "line": 8, "text": "…",
           "procs": {"locale": 1}, "count": 1, "cause": "system-file", "recipe": null}
        ],
        "unattributed": 0
      },
      {
        "mode": "tty",
        "total": 11,
        "secs": 0.27,
        "by_name": {"zsh": 4, "starship": 2, "path_helper": 1, "locale": 1, "fzf": 1, "fnm": 1, "security": 1},
        "by_line": [
          {"file": "~/.zshrc", "line": 44, "text": "[[ -n $TTY ]] && eval \"$(starship init zsh)\"",
           "procs": {"starship": 2}, "count": 2, "cause": "prompt-only", "recipe": null},
          {"file": "~/.zshrc", "line": 51, "text": "source \"$BREW_PREFIX/share/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh\"",
           "procs": {"zsh": 2}, "count": 2, "cause": "prompt-only", "recipe": null}
        ],
        "unattributed": 7
      }
    ]
  },
  "shims": [
    {"cmd": "python3", "manager": "pyenv", "path": "~/.pyenv/shims/python3", "procs": 84, "ms": 432,
     "direct": {"path": "~/.pyenv/versions/3.12.2/bin/python3", "procs": 1, "ms": 30},
     "active": true, "resolved": {"path": "~/.pyenv/shims/python3", "procs": 84, "ms": 432}, "recipe": "pyenv-fast"}
  ],
  "hooks": [
    {"event": "PostToolUse", "matcher": "Edit|Write", "source": "plugin:some-plugin", "script": "run-python.sh",
     "interpreter": "python3.12", "resolves_to": "~/.pyenv/shims/python3.12", "via_shim": true, "est_procs": 84,
     "recipe": "pyenv-fast"}
  ],
  "watch": {
    "secs": 300, "total_new": 1420, "seen": 1310,
    "by_parent": [
      {"name": "SomeMenuBarApp", "count": 640, "top_children": {"zsh": 4, "security": 43},
       "shells": [{"flags": "-ilc", "times": 4, "procs_each": 5, "interval_s": 75}]}
    ],
    "chains": [
      {"levels": [{"name": "launchd", "n_pids": 1, "pids": [{"pid": 1, "start": 1796900000.1, "alive": true}]},
                  {"name": "git", "n_pids": 1, "pids": [{"pid": 4242, "start": 1796950000.5, "alive": false}]},
                  {"name": "bash", "n_pids": 1, "pids": [{"pid": 4300, "start": 1796950001.2, "alive": false}]}],
       "count": 3042, "per_sec": 25.3, "first_t": 0.3, "last_t": 119.8, "children": {"sleep": 3042}, "orphan": true}
    ],
    "chains_rest": {"kinds": 2, "count": 17}
  }
}
```

约定：
- `mode`：`notty` = 没有终端（应用为了抓环境变量起的 shell），`tty` = 伪终端（终端窗口里的 shell）。两种都测，取两次里较小的一次
  （单次超过 5 秒就不再重复）。`secs` 是主 shell 从开始到退出的时间。
- `shell_start.rc` 是这次实际读的那份 `.zshrc`（`ZDOTDIR` 指到别处时不是 `~/.zshrc`）。
- `shell_start` 的可选键，只在出现那种情况时才写：
  - `rc_found: false`：没有找到 `.zshrc`；
  - 每种方式里 `incomplete: true`：启动在限定时间内没结束，被终止，数字只是卡住之前的；
  - 每种方式里 `background: N`：主 shell 退出后还有 N 个它留下的后台进程在跑（连续 1 秒没有新进程就停止计数）；
  - 每种方式里 `trace_broken: {"file", "line"}`：配置自己删掉或换掉了归因用的 DEBUG trap（或关了 `DEBUG_BEFORE_CMD`），
    从这里起新起的进程都算 `unattributed`。`line` 定位不到时是 `null`。
- `by_line` 按 `count` 从大到小；`file` 是启动文件（`~/.zshrc`、`/etc/zprofile` 等）里的行，被它间接执行的代码都记在这一行上。
- `cause` 和 `recipe` 用 `scripts/sa/catalog.py` 里的固定代号（`references/recipes.md` 每个 recipe 一节，标题锚点就是代号），
  认不出来填 `null`。`by_name` 各项之和必须等于 `total`；`by_line` 的 `count` 之和加 `unattributed` 必须等于 `total`
  （`schema.py` 会查）。代号表：

| cause | 含义 | recipe |
|---|---|---|
| `nvm-auto-use` | 加载 nvm 时自动切版本 | `nvm-no-use` |
| `pyenv-init` | `eval "$(pyenv init …)"` | `pyenv-init-static` |
| `tool-init-eval` | `eval "$(X init zsh)"` 这类输出固定的初始化 | `cache-init` |
| `prompt-only` | 只在有终端时才用得上（提示符、语法高亮、按键绑定） | `tty-gate` |
| `cat-file` | `$(cat 文件)` | `read-builtin` |
| `secret-fetch` | 启动时取密钥（钥匙串等） | `null`（不缓存密钥，见 safety） |
| `per-shell-init` | 每个 shell 必须各跑一次（如 `fnm env`） | `null` |
| `system-file` | `/etc` 下的系统文件 | `null`（不动） |
| `self-fork` | shell 自己 fork，不执行新程序 | `null` |

- 垫片和钩子的行（`shims[]`、`hooks[]`）没有 `cause`，`recipe` 由它们自己直接写：经垫片的命令是 `pyenv-fast`；钩子来源是用户自己的
  `~/.claude/settings.json` 时是 `hook-absolute-interpreter`（插件和仓库里共享的 `.claude/settings.json` 里的钩子是别人维护的文件，不给这一项，只给 `pyenv-fast`）。
- `prompt-only` 的 `recipe`：这一行在 `notty` 里也带出进程时，两种方式下都填 `tty-gate`；只在 `tty` 里带出进程
  （说明已经只在终端里加载了）时填 `null`，不算待办。
- 只有「这一行在 `shell_start.rc` 那个文件本身里」才填 `recipe`。`compare` 只能把 rc 换成另一份来比较，`.zshenv`、
  `.zprofile`、`.zlogin` 和 rc 用 `source` 带进来的文件两边读的都是当前那一份，改了这些文件里的行验证不了，所以这些行
  保留 `cause`、`recipe` 填 `null`，并多一个键 `outside_rc: true`（只在「本来有改法、因为不在 rc 里而不给」时才写）。
  终端输出、报告和「下一步」都按这个键说「不给改法」和原因，不会让人为了这些行去备份、修改或比较 rc。
  给 `compare` 加上比较别的启动文件的能力之前，这条规则不变。
- `shims[]`：`path` 是垫片自己，`procs`/`ms` 是经垫片调一次的开销，`direct` 是绕过垫片直接调解释器的开销。
  `active`（可选，布尔）= 在登录 shell 的 PATH 上，这个命令名最先找到的是不是这个垫片；`resolved`（可选，形状同 `direct`）=
  最先找到的那个东西和它的开销。`recipe` 只在 `active` 为真、并且量成了的时候填。
  量不成时写 `error`（中文原因）：写在行上 = 垫片自己调用失败，这一行不下结论；写在 `direct` / `resolved` 里 = 那一项没量
  （比如它不在可信目录里），其余照常。
- 登录 shell 的 PATH 和版本管理器的根目录（`PYENV_ROOT` 等）由 `shims.login_info()` 取：干净环境起一次登录 shell，
  用随机的起止标记把要的值包起来，读到结束标记就停。超时或缺标记时抛 `LoginPathError`，不退回某个默认 PATH 继续算
  （那样会给出看似正常的错误结论）。这个 shell 起在新会话里、工作目录是家目录（不是工具运行的目录，否则 `$PWD/bin` 这类
  写法会把当前仓库放进 PATH），超时、被中断或正常结束后都用 `shellstart.kill_session` 杀掉会话里剩下的进程。`hooks.py` 复用它。
- 可信目录（`shims.trusted_dirs` / `is_trusted`）：登录 shell PATH 上的绝对路径条目、各版本管理器的垫片目录和版本目录、
  快速入口目录；当前项目目录、`~/.claude/plugins` 和每个插件的根目录永远不算，指向那里的链接也不算
  （`shims.untrusted_roots`：`shims` 和 `hooks` 用同一份；工具在家目录或家目录的上层运行时没有「当前项目」）。
  工具只运行可信目录里的程序。
- `hooks[]`：解释器是从钩子命令和它调用的脚本里静态读出来的（最多跟 4 层）；有读不懂的部分时 `interpreter` 填 `null`，
  不猜。`est_procs` = 解释器按登录 shell 的 PATH 解析到的那个东西调一次的进程数；没量时是 `null`，并在 `note` 里写原因
  （不在可信目录里、调用失败）。应用里钩子实际用的 PATH 可能和登录 shell 不同，输出里要说明。
  同一条命令登记多次只算一行（按事件、匹配、来源、命令文本的摘要去重）。
- `watch`：`total_new` 是全机新起的进程数，从进程号的推进估出来；观察期间进程号绕回过就只能给下限，这时写
  `total_exact: false`，报告不显示覆盖率。首次看到时父进程已经是 launchd、但进程组不是它自己的，归到
  「（父进程已退出，无法归并）」，不记在 launchd 名下。
- `watch.by_parent[].shells[]`：`flags` 是这个 shell 的选项，多个用空格连接，没有则为空串，没读到则是 `"?"`
  （进程在两次读取之间换成了别的程序，或者 argv[0] 不是 shell）；`procs_each` 不含 shell 自己。
  只记 shell 自己的前导选项：到第一个不是选项的参数为止，长选项只认固定的几个，短选项只认已知字母的组合。
  只有交互式的 shell（选项里有 `-i`）才提示「每次都完整执行启动文件」；只带 `-l` 的登录 shell
  （Claude Code 的 Bash 工具就是这样起的）读的是 `~/.zprofile`、`~/.zlogin`，不提示。没带 `-i` 但标准输入是终端的 zsh
  也是交互式的，那是用户自己开的 shell，不在提示范围内。
- `watch.chains`（可选，旧快照没有，`schema` 版本不变；`report` 缺了就不画这一块）：观察当场记下的「频繁起进程的父进程」的祖先链，
  按链的形状（各级程序名组成的序列）归并，按 `count` 从大到小，只留前 8 条，其余合并成 `chains_rest: {kinds, count}`（有才写）。
  - `levels[]` 从最早的祖先（launchd）排到直接起进程的那个；每级 `name`（程序文件名）、`n_pids`（这一级在这种链下出现过多少个不同的进程）、
    `pids[]`（最多 5 个，每个 `pid`、`start` 启动时间的 epoch 秒或 `null`、可选的 `alive`）。**只记这三样**：不记命令行参数和环境变量。
    `alive` 是观察结束时核对的（pid 还在、启动时间也对得上才算还在运行，pid 被复用了算已退出）；没核对就不写这个键。
  - `count` / `per_sec` 是这种链下起的进程数和每秒几个，`first_t` / `last_t` 是第一个和最后一个被看到的时间（从观察开始算的秒数），
    `children` 是它们的程序名和个数。
  - 数据来源：`observe()` 每次发现新进程、以及开始时给已有进程建表时，在同一轮里读它的父进程号、名字和启动时间
    （`proctrack.start_time`，读 libproc，不起子进程，轮询间隔不变），之后用这份记录往上走到 launchd（pid 1）。
    父进程已经退出，是因为记录里没有它；pid 被复用，是因为记录里那个 pid 的启动时间晚于它的子进程。
    这两种情况链就停在那里，写 `broken: "exited"` 或 `"reused"`，不往上猜。首次看到时已经挂在 launchd 下、但进程组不是它自己的进程，
    父进程已经没了，写成 `levels: []` 加 `broken: "exited"`。
  - `orphan: true`（只在为真时写）：链顶紧挨着 launchd 的是 `sh`、`bash`、`zsh` 等 shell 或 `git`，它们通常不是 launchd 直接启动的，
    多半是原来的父进程退出后被接管的，输出里说「可能是遗留的孤儿进程」。launchd 自己的任务也可能是 shell 脚本，所以只说「可能」。
- 缺哪一段就没有那个键（比如只跑了 `shell`）。报告必须能处理任意子集。
- 路径一律把家目录写成 `~`（`sa.tilde` / `sa.tilde_text`，只有家目录本身和它里面的东西才换，`/Users/bobby` 不算在 `/Users/bob` 里）。

## 归因怎么做

每种启动方式先在干净环境里数一遍（什么都不装，这一遍决定「多少个、哪些程序」），再带着跟踪起一遍决定「哪一行」：
- 临时 `ZDOTDIR` 里的包装 `.zshenv` 在读用户任何启动文件之前装一个 DEBUG trap。每条命令执行前，trap 往一个继承下来的
  管道（文件描述符号 ≥ 200，避开配置常用的 3–9）写一条记录：调用栈（`$funcfiletrace`）、当前 `文件:行号`、进程号、时间。
  不写命令文本，不写任何变量的值，不碰 stderr——所以配置自己的重定向（`cmd 2>文件`、`x=$(cmd 2>&1)`）收不到任何东西，
  被测 shell 的行为也不变。不用 xtrace：它的输出是展开后的命令文本，而且走 stderr。
- 进程归到哪一行：它自己写过记录（子 shell）→ 它第一条记录所在的行；否则 → 父 shell 在它启动之前的最后一条记录所在的行
  （启动时间从 libproc 读）；父进程是普通程序 → 跟父进程走；都对不上 → `unattributed`。
- 临时 `ZDOTDIR` 里有三个包装文件（`.zshenv`、`.zprofile`、`.zshrc`）。前两个各做一遍「恢复用户的 `ZDOTDIR` → `source` 用户的文件 →
  记下用户文件留下的 `ZDOTDIR` → 把 `ZDOTDIR` 换回包装目录」：用户的 `.zshenv` 看到的是没设 `ZDOTDIR` 的环境；用户的
  `.zprofile` 看到的是 `.zshenv` 设的那个（`~/.config/zsh` 这类布局里 `$ZDOTDIR/env.zsh` 才找得到），它自己设了 `ZDOTDIR` 的话，
  下一个读的 `.zshrc` 也来自那里。`.zshrc` 的包装是最后一个：它在 `source` rc 之前把 `ZDOTDIR` 还给用户（不再换回），所以 rc 看到的
  跟平常一样；之后 zsh 读的 `.zlogin`、`.zlogout` 没有包装，直接是用户那份（从还回去的 `ZDOTDIR` 找，没设就在家目录），里面的行照样被
  DEBUG trap 记到行，但它们不是 rc 本体，行上即使认出了原因也不给改法（见上面的 `outside_rc`）。`compare` 用的是同一个包装（`shellstart.Wrapper`），没有自己的一份。
- 看不到的如实说：`/etc/zshenv` 在 trap 装上之前执行，它起的进程算 `unattributed`；包装文件在每个启动文件之后各做一次
  检查，发现 trap 被删、被换或 `DEBUG_BEFORE_CMD` 被关，就写 `trace_broken`，之后的不再归因。
- 装了 DEBUG trap 后 zsh 不再把子 shell 的最后一条命令直接 exec 掉，跟踪那一遍会多出一些替身 zsh；两遍对齐时先扣掉它们，
  总数以不装任何东西的那一遍为准。

## 隐私与安全（硬性，写进代码）

1. 不读也不碰密钥类文件。名单只有一处：`secretfiles.py`（`.env*`、`*.pem`、`*.key`、`id_rsa*`、`credentials*`、`secrets.*`、
   `.npmrc`、`.netrc`、名字里带 `token` / `secret` / `password` 的文件等），按文件名和链接指向的文件名判断，打开之前就拒绝。
   `lines` 另外只肯显示 zsh 启动文件、它们的备份和 `.zsh` / `.sh` / `.bash` 文件。启动文件 source 到的文件如果在名单里，
   那一行照常计数，但行文本不读。
2. 配置行的文本只输出「带出了进程的那几行」和 `lines` 点名的那几行，并且过 `mask.py`。遮盖是白名单式的：默认遮，只有认得出
   是结构、命令名、选项、变量名和路径的部分才显示；参数里的字面量、数字、带凭据的 URL、长串（24 位以上必遮）、注释换成 `…`；
   赋值只显示路径列表和单个命令替换，名字像密钥的赋值不显示任何值（值是单个命令替换时只留命令名）；凭据类选项
   （`-p`、`--token` 等）和 `echo` / `print` 后面的参数全遮；认不出结构的行整行显示成 `…`。
   已知遮不住的（逐行、没有上下文决定的）：写成普通小写单词（16 个字母以内）的参数照常显示，例如 `ssh bastion` 里的主机名、`mytool connect tiger` 里的口令；长得像路径的值、短的带数字路径段也会显示；逐行处理，多行字符串和 here-document 的中间行如果恰好是小写单词，会被当成命令显示。
   保证什么、不保证什么写在 `mask.py` 的模块说明里；`tests/test_mask.py` 的 `KNOWN_GAPS` 钉着这些情形，哪天堵上了测试会提醒。
3. 归因用的记录只有「调用栈、文件:行号、进程号、时间」（见上一节），只在内存里解析，不落盘、不打印、不进 JSON。
4. 进程信息只取：可执行文件名、数量、父子关系、启动时间和存活时间；shell 额外取选项（如 `-ilc`）。不取命令行全文，不读任何进程的环境变量。
5. 读 `~/.claude/settings.json` 和插件的 `hooks.json` 时只取 `hooks`（和判断插件是否启用的 `enabledPlugins`），其余键不解析不输出；
   钩子命令文本不输出，只输出脚本文件名或 PATH 上的程序名，认不出时写「（未知命令）」。
6. 输出（终端、JSON、HTML）不含主机名、用户名、邮箱；路径用 `~`。`compare` 只列名字：变量（导出的和没导出的）、别名、函数、补全、按键绑定、
   提示符、`ulimit -a`、`zstyle`、`trap` 的内容都只在 shell 里算成摘要再送出来，输出里只说「哪一项变了」；只有 PATH 和 fpath 列目录。
   某种启动方式里出现「两边都有、摘要不同」的项时，`compare` 把旧配置在这种方式下再起一次；两次旧配置之间摘要就不同的项是「每次启动都会变」的（时间、随机数存进了变量），从差异里去掉，按名字写在这种方式结果的 `volatile`（`[{key, title, names}]`，没有就是空列表）里，输出里单独一行，不计入结论；多起的这一次失败或超时算没比完（退出码 4）。只适用于两边都有的项，新增和删除照旧算差异。
7. 不联网。HTML 是单文件：样式、脚本、图都内联，不引外部字体或 CDN。
8. 只读：除了 `--json`、`--out`、`-o` 指定的输出，不写任何文件；临时目录用 `tempfile`，里面只放 source 用户真实启动文件的
   包装文件（只含路径，不含 rc 的内容），用完删，被 Ctrl-C 中断时也删。被测的 shell 会真的执行用户的启动文件，启动文件自己的副作用（`compinit` 写 `.zcompdump` 等）照常发生，这不在工具的控制之内，文档里要说明。
9. 不执行钩子，也不执行钩子文本或钩子脚本里点名的任何文件：`hooks` 只做静态扫描，量开销时只运行可信目录里的解释器
   （见上面「可信目录」）。在别人的仓库里运行本工具，仓库自带的文件不会被执行。
10. 测量用干净环境起 shell：只给 `HOME USER LOGNAME SHELL PATH(=/usr/bin:/bin:/usr/sbin:/sbin)`，`tty` 方式另给 `TERM`。
    两种方式的 shell 都起在新会话里：`notty` 不能有控制终端，否则在终端里运行本工具时它会经 `/dev/tty` 拿到终端，数就错了。
