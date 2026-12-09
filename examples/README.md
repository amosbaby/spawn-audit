# 示例报告

`sample-report.html` 是示例报告，由 `tests/fixtures/report/timeline-1.json` … `timeline-4.json` 生成：四个时点的进程数、行号、机器规格和日期取自 `references/casebook.md` 记录的那次排查，配置行只保留常见工具的初始化写法，不含用户名、主机名、路径和任何密钥。直接用浏览器打开就能看；地址后面加 `#theme=dark` 或 `#theme=light` 可以强制深色或浅色。

自己重新生成（在仓库根目录）：

```sh
/usr/bin/python3 -c 'import json,sys; sys.path.insert(0, "scripts"); from sa import report; open("examples/sample-report.html", "w", encoding="utf-8").write(report.render([json.load(open("tests/fixtures/report/timeline-%d.json" % i, encoding="utf-8")) for i in (1, 2, 3, 4)]))'
```

用自己机器的数据：先跑 `scripts/spawn_audit.py doctor`，它会写出快照和报告。
