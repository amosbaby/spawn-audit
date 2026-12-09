# 示例报告

`sample-report.html` 是用合成数据生成的示例（`tests/fixtures/report/timeline-1.json` … `timeline-4.json`，一台虚构机器的四个时点），不含任何真实机器的数据，直接用浏览器打开就能看；地址后面加 `#theme=dark` 或 `#theme=light` 可以强制深色或浅色。

自己重新生成（在仓库根目录）：

```sh
/usr/bin/python3 -c 'import json,sys; sys.path.insert(0, "scripts"); from sa import report; open("examples/sample-report.html", "w", encoding="utf-8").write(report.render([json.load(open("tests/fixtures/report/timeline-%d.json" % i, encoding="utf-8")) for i in (1, 2, 3, 4)]))'
```

用自己机器的数据：先跑 `scripts/spawn_audit.py doctor`，它会写出快照和报告。
