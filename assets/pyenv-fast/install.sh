#!/bin/bash
# Installs the pyenv fast path (python3 next to this file) into ${PYENV_FAST_DIR:-$HOME/.local/pyenv-fast}:
#   bin/python3          the fast path itself
#   bin/python, bin/python3.X   relative links to it, one per interpreter name in $PYENV_ROOT/shims
#   check.py             compares the fast path with pyenv's real shim (it saves pyenv-init.saved here when run)
#   pyenv-root           the pyenv root found now, read by bin/python3 (pyenv's own shims carry it too)
# Safe to run again: identical files are left alone, different ones are backed up with a timestamp first
# (<name>.bak-<time>, left next to the file). Edits no start-up file; it prints the PATH line to add yourself.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=${PYENV_ROOT:-$HOME/.pyenv}
root=$(cd "$root" 2>/dev/null && pwd || printf '%s' "$root")
dest=${PYENV_FAST_DIR:-$HOME/.local/pyenv-fast}
stamp=$(date +%Y%m%d-%H%M%S)

show() { # home directory as ~
	case $1 in
	"$HOME" | "$HOME"/*) printf '~%s' "${1#"$HOME"}" ;;
	*) printf '%s' "$1" ;;
	esac
}

backup() { # move an existing file or link out of the way
	local bak="$1.bak-$stamp"
	mv "$1" "$bak"
	echo "  旧的 $(show "$1") 已备份为 $(show "$bak")"
}

put() { # put SRC DST MODE
	if [[ -f $2 && ! -L $2 ]] && cmp -s "$1" "$2"; then
		echo "  $(show "$2") 已是这个版本，没动"
		return
	fi
	if [[ -e $2 || -L $2 ]]; then backup "$2"; fi
	cp "$1" "$2"
	chmod "$3" "$2"
	echo "  已安装 $(show "$2")"
}

if [[ ! -d $root/shims ]]; then
	echo "没找到 pyenv：$(show "$root")/shims 不存在。快速入口只对 pyenv 的 python 垫片有用，没有装 pyenv 就不需要它。" >&2
	echo "（pyenv 装在别处的话，先设好 PYENV_ROOT 再运行。）" >&2
	exit 1
fi

echo "安装 pyenv 快速入口到 $(show "$dest")："
mkdir -p "$dest/bin"
put "$here/python3" "$dest/bin/python3" 755
put "$here/check.py" "$dest/check.py" 644
printf '%s\n' "$root" >"$dest/pyenv-root.new"
put "$dest/pyenv-root.new" "$dest/pyenv-root" 644
rm -f "$dest/pyenv-root.new"

shopt -s nullglob
for shim in "$root"/shims/python*; do
	name=${shim##*/}
	[[ $name =~ ^python(3(\.[0-9]+)?)?$ ]] || continue # not python3-config, pip, idle ...
	[[ $name == python3 ]] && continue
	link=$dest/bin/$name
	if [[ -L $link && $(readlink "$link") == python3 ]]; then
		echo "  $(show "$link") -> python3 已存在，没动"
		continue
	fi
	if [[ -e $link || -L $link ]]; then backup "$link"; fi
	ln -s python3 "$link"
	echo "  已建链接 $(show "$link") -> python3"
done
for link in "$dest"/bin/python*; do # links whose shim is gone (e.g. after `pyenv uninstall`): harmless, named
	name=${link##*/}
	[[ -L $link && ! -e $root/shims/$name ]] || continue
	echo "  提示：$(show "$link") 对应的垫片已经没有了，它会退回 PATH 上后面的同名程序；不需要可以删掉它"
done

case $dest in
"$HOME"/*) line="export PATH=\"\$HOME${dest#"$HOME"}/bin:\$PATH\"" ;;
*) line="export PATH=\"$dest/bin:\$PATH\"" ;;
esac

cat <<EOF

装好了。本脚本没有改任何启动文件，还差一步要你自己做：
1. 把下面这一行加进 ~/.zshrc（或你用的 shell 的启动文件），放在 pyenv 那几行之后，
   这样它排在 pyenv 的垫片前面：
       $line
2. 验证它和真垫片的行为逐例一致（会真的调很多次垫片，要几十秒）：
       /usr/bin/python3 $(show "$dest")/check.py
   以后升级 pyenv 或 pyenv install 新版本后再跑一次；它会点名还没有链接的解释器名字（重跑本脚本即可补上）。
3. 只对之后启动的程序生效：新开终端窗口；桌面应用（包括 Claude 应用）要退出后重新打开。

它留下的文件都在 $(show "$dest") 里：bin/python3 和指向它的链接、check.py、pyenv-root（记下的 pyenv 根目录
$(show "$root")），跑过 check.py 后还有 pyenv-init.saved，重装时被替换的旧文件是 *.bak-时间。
pyenv 换了位置后重跑本脚本，pyenv-root 会跟着更新。
卸载：从启动文件里删掉上面那一行，再删掉 $(show "$dest") 这个目录。
EOF
