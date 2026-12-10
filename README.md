# spawn-audit

公司统一安装的安全软件会检查 Mac 上每一个新起的进程。有些常见配置会让一个很小的动作带出几十到上百个进程：在一台机器上，开一个交互式 zsh 要起 211 个进程，调一次经 pyenv 垫片（版本管理器放在 PATH 里、和真程序同名的小脚本）的 `python3` 要起 84 个。桌面应用还会在后台反复起这种 shell，于是机器变卡、风扇转。那台机器按下面的流程改完，开一个 shell 从 211 个降到 5 个。

spawn-audit 把这套流程做成了工具：数清楚每种操作起多少个进程 → 落到配置文件的具体哪一行 → 给出不改变行为的改法 → 验证改前改后 shell 的最终状态一致 → 生成前后对比的报告。它可以直接在命令行里用，也可以作为 Claude Code skill，让 agent 带你一步步做。

## 三步上手（命令行）

在本目录下运行。只需要系统自带的 `/usr/bin/python3`，不用装任何包。

**1. 体检**（只读，几秒到几十秒）

```sh
/usr/bin/python3 scripts/spawn_audit.py doctor --out ~/spawn-audit-out --label 改前
```

它会真的起 shell、调垫片来数进程，在终端里打印结果，并写出 `~/spawn-audit-out/snapshot-<时间>.json` 和 `~/spawn-audit-out/report.html`。`--out` 建议固定用同一个目录：目录里的所有快照会按时间排成一条时间线。`~` 不要加引号，否则会建出一个名叫 `~` 的目录。

**2. 看报告**

```sh
open ~/spawn-audit-out/report.html
```

首屏告诉你有几种改法、涉及几处、先改哪一个（终端末尾的「结论」说同一句话）；每一处的改法、代价和验证办法在 `references/recipes.md` 里，小节标题就是报告里的代号（如 `nvm-no-use`、`tty-gate`）。标了「不用改」的行有意不动，报告里写了原因。`~/.zprofile`、`~/.zshenv`、`~/.zlogin` 或被 `source` 进来的文件里的行只列原因、不给改法：`compare` 只能比较 `~/.zshrc`，验证不了别的文件里的改动。

**3. 改一处，验证，再测**

```sh
cp -p ~/.zshrc ~/.zshrc.bak-$(date +%Y%m%d)-tty-gate                # 先备份
/usr/bin/python3 scripts/spawn_audit.py compare ~/.zshrc ~/.zshrc    # 第一次用前先自比，应退出码 0
# ……按 references/recipes.md 里对应的小节改 ~/.zshrc，一次只改一处……
zsh -n ~/.zshrc                                                      # 语法检查，应无输出
/usr/bin/python3 scripts/spawn_audit.py compare ~/.zshrc.bak-$(date +%Y%m%d)-tty-gate
/usr/bin/python3 scripts/spawn_audit.py doctor --out ~/spawn-audit-out --label 改了tty-gate
```

`compare` 只给一个参数时，拿它和当前的 `~/.zshrc` 比，两种 shell（应用在后台起的、没有终端的 shell，和终端窗口里的 shell）各比一次。退出码：

| 退出码 | 含义 | 怎么办 |
|---|---|---|
| 0 | 两种 shell 启动后，比较过的那些项（下面命令表里 `compare` 一行有清单）一致；没比较的项输出里列出了 | 保留 |
| 1 | 只有没有终端的 shell 不同 | 做 `tty-gate` 时是预期的，逐条确认差异都是提示符、高亮、按键这类；差异里有 PATH 不算预期，要撤回这一处门控；其他改法出现 1 就恢复备份 |
| 2 | 终端窗口里的 shell 也变了 | 逐条核对；加 `pyenv-fast` 那一行时预期是 2（只有 PATH 里多一个目录），其他情况不接受就恢复备份 |
| 4 | 比较没做完（找不到文件、启动卡住、配置里有 `exit` 让 shell 提前退出等），输出里写了是哪一种 | 不能当作一致 |

恢复备份：`cp -p ~/.zshrc.bak-<…> ~/.zshrc`。`~/.zshrc` 是指向别处（比如 dotfiles 目录）的链接时，备份放在链接指向的文件旁边，恢复时也写回那个文件，细节见 `references/safety.md`。改动只对之后启动的程序生效：终端开新窗口即可，桌面应用要退出后重新打开。

### 全部子命令

| 命令 | 做什么 |
|---|---|
| `doctor [--out DIR] [--label TEXT] [--watch-secs N]` | 全套：数 shell、垫片、钩子，存快照，重写报告，打印下一步。`--out` 默认 `./spawn-audit-out` |
| `shell [--rc FILE] [--label TEXT] [--json FILE]` | 只数开一个 shell 带出的进程，并归到配置文件的行；`--rc` 改测另一份配置 |
| `compare OLD_RC [NEW_RC]` | 两份配置启动后的最终状态逐项对比，`NEW_RC` 默认 `~/.zshrc`。比的有 PATH、变量（导出的和没导出的）、别名、函数、选项、按键、行编辑器部件、钩子函数、提示符、fpath、补全、umask 和当前目录、`ulimit -a`、`zstyle`、`trap`。只列哪一项变了（变量、别名、函数、按键绑定、提示符、trap 都不显示内容），PATH 和 fpath 列目录。退出码 0 只表示这些项一致，没比的项（启动耗时、后台进程、整张命令哈希表和定时事件表——所以配置里显式写的 `hash 名字=路径`、`sched` 看不到——、zsh 每次都变的参数等）输出里会列出 |
| `shims [--json FILE]` | `python3` 这类命令经垫片调一次的开销，和直接调解释器对比 |
| `hooks [--json FILE]` | Claude Code 钩子（每次工具调用等时刻自动运行的命令）会不会经过垫片；只读配置，不执行钩子，也不执行钩子里点名的文件 |
| `watch --secs N [--root PID] [--json FILE]` | 观察 N 秒，看后台哪些程序在起进程、有没有反复起 shell |
| `report A.json [B.json ...] -o report.html [--title T]` | 把几份快照按给出的顺序排成时间线 |
| `lines FILE 首行 [末行]` | 看 zsh 启动文件（或它的备份、`.zsh` / `.sh` 文件）的几行，值、字面量和长串会被遮成 `…`；一次最多 80 行。密钥类文件按文件名直接拒绝 |

退出码：0 正常；`compare` 的 1、2 见上表；3 对应模块没装；4 测量没做完（含结果写不出去）；64 参数错误（含 `report -o` 写不了）；130 被 Ctrl-C 中断；143 / 129 被 SIGTERM / SIGHUP 终止（128 加信号号，清理和 Ctrl-C 一样）。每个子命令都有 `--help`。

退出码 4 时数字不能用。最常见的是 shell 启动在限定时间内没结束（配置里有东西在等输入或等网络）：`doctor` 仍会写快照和报告，但终端输出末尾「结论」的第一句和报告的标题都是「这次没量完」。另一种是启动没有走到 `.zshrc`（某个启动文件里的 `exit` 或 `exec` 让 shell 提前结束了，或者以别的办法绕开了本工具的包装）：不是「卡住」，输出里写的是「没有走到 .zshrc」，数字同样只算到那一步，不能用。配置卡住时一次 `doctor` 可能要几分钟，在 agent 的工具里运行要给足超时。被 Ctrl-C 中断时，工具起的 shell 和它们的子进程都会被结束，临时目录会删掉。

## 报告里有什么

直接打开 `examples/sample-report.html` 看一份示例（四个时点的时间线，数字取自 `references/casebook.md` 里的案例）。内容依次是：结论和最该先改的一项；每次改动之后少了多少（同一目录里有两份以上快照时才有）；这些进程从哪几行来；可以怎么改；不建议动的和原因；命令经过垫片的开销；Claude Code 的钩子；后台观察（跑了 `watch` 或 `--watch-secs` 时才有）；最后是测量方法和局限。

## 作为 Claude Code skill 使用

把整个目录拷到或链接到个人 skill 目录：

```sh
ln -s "$PWD" ~/.claude/skills/spawn-audit      # 在本目录下运行；或者 cp -R . ~/.claude/skills/spawn-audit
```

新开一个 Claude Code 会话后，说「电脑好卡，风扇一直转」「开终端很慢」「python3 怎么这么慢」「Claude Code 每次调工具都卡一下」之类的话会自动触发；也可以直接输入 `/spawn-audit`。agent 会按 `SKILL.md` 带你走：确认环境 → 体检 → 你挑一项 → 备份、给你看要改的那一行和改法、等你同意后再改 → 验证 → 再测 → 收尾时给你前后对比、备份清单和恢复办法。每次改动都要你点头。

## 它读什么、不读什么、不做什么

担心「这东西会不会把我的密钥读走」，看这一节。完整规则在 `references/safety.md`，实现约定在 `docs/DESIGN.md`「隐私与安全」。

- **读**：`~/.zshrc` 等启动文件（通过真的启动 shell 来数进程；归因时在 shell 里装一个只记「文件:行号、进程号、时间」的跟踪，不记命令文本和任何变量的值，也不写 stderr，所以配置自己的重定向收不到它、shell 的行为不变）；进程表里的程序名、父子关系、启动时间和 shell 的选项；`~/.claude/settings.json` 和插件 `hooks.json` 里的 `hooks` 一段，以及钩子调用到的脚本（只为认出它用哪个解释器）。
- **不读**：`.env*`、`*.pem`、`*.key`、私钥、`credentials*`、`secrets.*`、`.npmrc`、`~/.npm_token` 之类的密钥文件（按文件名在打开之前拒绝，名单在 `scripts/sa/secretfiles.py`）；任何进程的环境变量和完整命令行。
- **输出里不该有、工具尽力不带出**：密钥的值、主机名、用户名、邮箱；家目录写成 `~`。进程信息、`compare`、钩子三部分的输出都不带值。配置行的文本只显示带出了进程的那几行，并且默认遮盖：只有认得出是结构、命令名、选项、变量名和路径的部分才显示，其余换成 `…`（例如 `export FOO_API_KEY="$(security …)"`），认不出结构的行整行是 `…`。
- **遮盖遮不住的**：写成普通小写单词（16 个字母以内）的参数照常显示，例如 `ssh bastion` 里的主机名、`mytool connect tiger` 里的口令；长得像路径的值、短的带数字路径段也会显示；逐行处理，多行字符串和 here-document 的中间行如果恰好是小写单词，会被当成命令显示。完整清单在 `scripts/sa/mask.py` 开头的说明里，测试里有一张 `KNOWN_GAPS` 表钉着它们。**输出里本来就有**：变量名（如上面的 `FOO_API_KEY`）、配置文件的路径和行号、程序名、PATH 里的目录、钩子脚本的文件名。把报告或终端输出发给别人之前，自己先看一眼。
- **不写**：除了你用 `--out`、`--json`、`-o` 指定的输出，不写任何文件；不改你的任何配置。它会真的启动 shell 执行你的启动文件，所以启动文件自己的副作用照常发生，和开一个终端一样（比如 `compinit` 写 `~/.zcompdump`）。改动由你自己（或经你同意的 agent）做。`assets/pyenv-fast/install.sh` 只在你运行它时往 `~/.local/pyenv-fast` 放文件，也不改启动文件。
- **不做**：不联网；不执行钩子，也不执行钩子文本、钩子脚本或当前仓库里点名的文件（量开销时只运行登录 shell 的 PATH 和版本管理器目录里的解释器）；不关、不改、不绕过安全软件，也不建议给它加排除项；不缓存密钥。

## 适用范围和已知局限

- 只支持 macOS + zsh。
- 需要 `/usr/bin/python3`。没装命令行工具的机器先运行 `xcode-select --install`。
- 数字因机器而异：`references/` 里的 211、84 等是那一台机器的实测，你的以自己量到的为准。每种方式测两次取较小的一次（单次超过 5 秒就只测一次），前后差一两个属于正常波动。
- `watch` 靠轮询进程表，会漏掉寿命极短的进程；输出里给了全机新增总数和看到的比例。
- `hooks` 是静态推算：从钩子命令和它调用的脚本里读出解释器，按登录 shell 的 PATH 解析。读不懂的写「没认出」，不在可信目录里的写「没量」，都不下结论。Claude Code 应用里钩子实际用的 PATH 可能不同，以应用重启后的实际情况为准。
- 「终端窗口里每次 N 个」数的是 `zsh -l -i -c true` 起的进程：配置加载完就退出，不画提示符，所以第一次画提示符时（`precmd` 钩子、提示符主题）才起的进程不在里面。
- `compare` 比的是两份 rc 启动后的最终状态；比较的项在命令表里 `compare` 那一行，没比的项（启动耗时、后台进程、命令哈希表和定时事件表等）列在它的输出里，退出码 0 只说比较过的项一致。没导出的参数只比摘要：配置如果把每次启动都会变的东西（比如时间戳）存进了普通变量，工具会把旧配置再启动一次来识别这类值，按名字单独列出来，不计入结论；所以这些变量自己的改动看不出来，其余各项照常比。（只有出现「两边都有、值不同」的项时才多起这一次 shell。）
- 认不出原因的行，报告标「没认出来」，不给改法。
- 归因看不到的会明说：`/etc/zshenv` 起的进程、配置自己改了 DEBUG trap 之后起的进程，都算「没对到具体行」。
- 遮盖是逐行做的，没有上下文；它宁可多遮。被遮掉的行要改，自己打开文件改，不要让 agent 去读原文。
- 只在一台 Apple 芯片的 Mac（macOS 27、zsh 5.9、pyenv）上实测过。Intel Mac、别的版本管理器、p10k 这类重提示符主题没有实测。
- 改了 PATH 或钩子要重启桌面应用才生效。

## 目录结构

```
spawn-audit/
├── SKILL.md                 # 给 agent 的操作规程（作为 Claude Code skill 时的入口）
├── README.md                # 本文件
├── docs/DESIGN.md           # 设计、快照格式、隐私约定
├── scripts/
│   ├── spawn_audit.py       # 命令行入口
│   └── sa/                  # 各测量模块、遮盖、报告
├── assets/pyenv-fast/       # pyenv 垫片的快速入口：install.sh、python3、check.py（对照测试）
├── references/
│   ├── casebook.md          # 一次完整排查的记录：211 → 5 是怎么来的
│   ├── recipes.md           # 每个改法：怎么认出来、原写法、改法、验证、代价
│   └── safety.md            # 安全与隐私规则
├── examples/                # 示例报告（数字取自案例）
└── tests/                   # 单元测试和夹具
```

## 跑测试

在本目录下：

```sh
/usr/bin/python3 -m unittest discover -s tests
```

只用标准库。测试只能在 macOS 上跑：有真的起 shell、读 libproc 的部分，在别的系统上不会跳过，会直接失败。名字带 `Live` 的测试类可能读本机的配置、垫片、钩子或进程表（`~/.zshrc`、本机的 pyenv 等）；没带 `Live` 的不读本机配置，其中一些会用合成的文件起真的进程，用的是临时的家目录。整套大约两三分钟，最慢的一个用本机真的 pyenv 垫片逐例对照，几十秒到一两分钟，随机器而定。

## 来龙去脉

为什么是这些改法、哪些结论能推广到别的机器、排查中走过哪些弯路，见 `references/casebook.md`。
