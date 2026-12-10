"""Fixed codes shared by the measuring modules, the report and references/recipes.md.

A cause says why a line of a start-up file (or a command, or a hook) starts processes; a recipe is the change that
removes them. Every recipe code is also a heading anchor in references/recipes.md. Add a code here first, then use it.
"""

CAUSES = {
    "nvm-auto-use": "加载 nvm 时自动切换 node 版本",
    "pyenv-init": "每次启动都执行 pyenv init",
    "tool-init-eval": "每次启动都让工具重新生成一段固定的初始化代码",
    "prompt-only": "只有在终端窗口里才用得上（提示符、语法高亮、按键绑定）",
    "cat-file": "用 $(cat 文件) 读文件",
    "secret-fetch": "启动时读取密钥（钥匙串等）",
    "per-shell-init": "每个 shell 都得各跑一次",
    "system-file": "系统自带的启动文件（/etc 下）",
    "self-fork": "shell 自己分出的子 shell，没有启动新程序",
}

# cause -> recipe that removes it (None: leave it alone; the report says why)
CAUSE_RECIPE = {
    "nvm-auto-use": "nvm-no-use",
    "pyenv-init": "pyenv-init-static",
    "tool-init-eval": "cache-init",
    "prompt-only": "tty-gate",
    "cat-file": "read-builtin",
    "secret-fetch": None,
    "per-shell-init": None,
    "system-file": None,
    "self-fork": None,
}

# why a row without a recipe is left alone (prompt-only: only when it is already limited to terminals)
KEEP_REASON = {
    "prompt-only": "已经只在终端窗口里加载，应用起的 shell 不受它影响。",
    "secret-fetch": "密钥不能缓存到磁盘；改成用到时才读，会让启动时抓环境变量的应用拿不到它。",
    "per-shell-init": "它给每个 shell 建自己的状态（比如各自的 node 版本目录），换成固定写法会让切换版本失效。",
    "system-file": "是系统文件，升级系统会被覆盖，不要改。",
    "self-fork": "没有启动新程序，安全软件要检查的东西很少；去掉它往往要牵动一大片配置。",
}

RECIPES = {
    "nvm-no-use": {
        "title": "加载 nvm 时加 --no-use",
        "summary": "在加载 nvm.sh 的那一行末尾加 --no-use。nvm 命令照常能用，只是开 shell 时不再自动切到默认版本。",
        "tradeoff": "如果 node 就是靠 nvm 的默认版本提供的，开 shell 后要自己 nvm use，或把那个版本的 bin 目录直接写进 PATH。",
        "measured": "案例实测：这一行从 177 个进程降到 0。",
    },
    "pyenv-init-static": {
        "title": "把 pyenv init 换成它输出的那几行",
        "summary": "eval \"$(pyenv init - --no-rehash)\" 每次都起一串进程，只为生成几行固定的代码。把这几行直接写进配置文件。",
        "tradeoff": "pyenv 升级后输出可能变化，要对照一次；assets/pyenv-fast/check.py 会在变化时提示。原写法不带 --no-rehash 时，静态写法会少掉启动时的那次 rehash（装了新版本后要手动 pyenv rehash）。",
        "measured": "案例实测：21 个进程降到 0，改前改后 shell 的最终状态逐项一致。",
    },
    "cache-init": {
        "title": "把工具的初始化代码缓存成文件",
        "summary": "eval \"$(工具 init zsh)\" 的输出只跟工具版本有关。存成文件，工具换了版本才重新生成，平时直接 source。",
        "tradeoff": "有的工具输出还取决于环境变量，要把这些变量一起记进缓存的校验行，否则改了变量不生效。",
        "measured": "案例实测：zoxide 的初始化从 1 个进程降到 0。",
    },
    "tty-gate": {
        "title": "只在有终端时加载提示符、高亮和按键绑定",
        "summary": "应用为了抓环境变量起的 shell 没有终端，提示符、语法高亮、fzf 按键在那里用不上。用 [[ -n $TTY ]] 包起来。",
        "tradeoff": "没有终端的 shell 里不再有这些功能（本来也用不上）。不能用 [[ -o zle ]] 判断，没有终端时它也是开的。",
        "measured": "案例实测：应用起的 shell 少 6 个进程，终端窗口里的 shell 不变。",
    },
    "read-builtin": {
        "title": "用 $(<文件) 代替 $(cat 文件)",
        "summary": "$(<文件) 由 shell 自己读文件，不启动 cat。如果 cat 被别名成别的程序，原写法起的还是那个更重的程序。",
        "tradeoff": "没有。",
        "measured": "案例实测：1 个进程降到 0。",
    },
    "pyenv-fast": {
        "title": "在垫片前面放一个快速入口",
        "summary": "pyenv 的垫片是 bash 脚本，每调一次 python3 要起几十个进程才找到解释器。快速入口按同样的规则选版本后直接运行解释器，特殊情况交回垫片。",
        "tradeoff": "多一个要维护的小脚本；pyenv 升级或安装新版本后要跑一次对照测试。",
        "measured": "案例实测：每次调用从 84 个进程、约 430 毫秒降到 1 个进程、约 30 毫秒；一个插件钩子每次触发从约 127 个进程降到 4 个。",
    },
    "hook-absolute-interpreter": {
        "title": "钩子里把解释器写成绝对路径",
        "summary": "钩子每次触发都会调一次解释器。自己写的钩子直接写解释器的绝对路径，就不经过垫片。",
        "tradeoff": "换机器或换版本时要改路径。别人维护的插件不要改它的脚本，改用「快速入口」。",
        "measured": "案例实测：经垫片调一次约 84 个进程、约 430 毫秒；直接调解释器 1 个进程、约 30 毫秒。",
    },
}

# Why a start that never read the .zshrc gives no result: said the same way by `shell` and by `compare`.
NOT_REACHED_WHY = "启动没有走到 .zshrc（某个启动文件让 shell 提前结束了，或者以别的办法绕开了本工具的包装）"

MODES = {"notty": "应用起的 shell（没有终端）", "tty": "终端窗口里的 shell"}
