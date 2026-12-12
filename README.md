# 科研知识库问答　|　Source-linked Research QA

一段话来自哪份文件？它属于哪个版本？原件变化后还能通过核验吗？本 Skill 让 Agent 先找候选段，再按论断回读文件，将结论与不确定性一起交给下一位核查者。

**版本 1.0.0**　[Agent 入口](SKILL.md) · [作品说明与小型对照](SUBMISSION.md) · [比赛题面](https://play.bohrium.com/challenge/challenge-80dd5ddc)

## 运行条件

把本目录作为一个 Skill 安装，保留 `scripts/`。Agent 读取入口，脚本可单独从命令行运行。Python 3.9+，建议 UTF-8 模式。默认不联网，不需要 API、账号或向量数据库。文本、表格、OOXML 与书目用标准库。PDF 依次尝试已安装的 PyMuPDF、Poppler 的 `pdftotext`、pypdf、PyPDF2，任一可用即可。离线环境优先使用现有工具。有安装权限且需要 Python PDF 后端时，可在自己的隔离环境运行 `python -m pip install "pypdf>=4,<7"`。扫描图像、图表读数与手写内容需额外的授权工具和目视核查。没有可用引擎时文件仍入清单，注明失败。

## 五分钟示例

以下为**自造示例**，只演示方法。先在一个空目录下执行，`K` 改成脚本路径，`W` 是本次独立工作区。Python 可执行文件名按本机调整。

```sh
K=/skills/weekly-skill/scripts/kb.py
W=demo-work
mkdir demo-lib
printf 'Title: Sky log\n\nOrion sample size = 18 fields.\n' > demo-lib/log.txt
printf '{"files":{"log.txt":{"version":"local-2","note":"demo register","family":"sky"}}}' > demo-policy.json
python3 -B "$K" -w "$W" scan demo-lib --policy demo-policy.json
python3 -B "$K" -w "$W" search "样本量"
python3 -B "$K" -w "$W" show --path log.txt
```

示意检索结果为 `log.txt`，`local-2`，`L3`，`Orion sample size = 18 fields.`。以下代码从真实命中提取 ID，再请求复核。仅在这个示例中预先知道要查的文字。

```sh
python3 - <<'PY'
import json, pathlib
rows=json.loads(pathlib.Path("demo-work/index.json").read_text(encoding="utf-8"))
row=next(r for r in rows if "Orion sample size" in r["text"])
claims=[{"id":"Q1.1","claim":"Orion 的观测规模为 18 个视场。","status":"supported",
         "refs":[{"id":row["id"],"version":"local-2","quote":"Orion sample size = 18 fields."}]}]
pathlib.Path("demo-claims.json").write_text(json.dumps(claims,ensure_ascii=False),encoding="utf-8")
PY
python3 -B "$K" -w "$W" check demo-claims.json
```

示意输出为 `{"ok":true,"errors":[],"checked":1,…}`，详情在 `demo-work/checked.json`。作答可写“Orion 记录了 18 个视场〔log.txt，管理版 local-2，L3〕”。附上核验文件中的完整哈希和引文。若追问仪器型号，补查设备名、表格与权限后仍缺证，应说明缺少仪器记录。示例中的视场个数无法说明仪器型号。

## 范围和版本

策略是 Agent 从本次许可和登记册转录的 UTF-8 JSON。无策略默认允许整个指定根，**仅在整棵目录都已获准时使用**。以下示意各字段。

```json
{
  "include": ["papers/*", "control/register.csv", "copies/*"],
  "deny": ["papers/closed", "copies/restricted.*"],
  "skip_dirs": ["staging"],
  "max_mib": 128,
  "files": {
    "papers/a.md": {
      "access": "read", "role":"document", "family":"W04",
      "version":"archive-B", "canonical":true,
      "source":"control/register.csv row 8", "note":"第二次入库，出版版本未知",
      "title":"Observing log", "metadata":{"record_id":"W04-B"}
    },
    "control/register.csv":{"role":"admin"},
    "papers/summary.txt":{"access":"inventory"}
  }
}
```

- 一律用相对根目录的、区分大小写的 `/` 路径，不以 `./` 开头，不以斜杠结尾。`files` 只接受精确相对路径。`include`、`deny`、`skip_dirs` 用 Python fnmatch，`*` 可跨层。拒绝目录时写目录名本身。只准访问特定文件时列实路径，避免宽泛通配符。`include` 限制内容读取，遍历仍可能看到文件名。若连名称也无权盘点，先收窄根或跳过其父目录。策略只支持文件级权限，有隐藏表或段落级限制时排除整个文件或先索取授权副本。
- `deny` 先于读取，`inventory` 只登记路径、类型和文件大小，不哈希、不提取，目录则不下钻。跳过链接、非常规对象和超限文件。`sha256` 可选，填登记册的完整预期哈希，不符则记录且不索引。变更许可或补充元数据后使用新 `-w` 重新扫描。`root.json` 为本机路径，不能随交接包分发。
- `role` 取 `document/admin/metadata/request/background`。不同权限、角色和版号要按真实记录逐路径赋值，副本不继承管理身份。`canonical` 仅决定相同字节的代表路径，否则用字典序。扩展名错误时优先指定能正确解析的代表。`title` 是展示值，`extracted` 和 `declared_metadata` 分存提取值和登记值。版本字段用字符串，找不到正式版号时保留 unknown。`family` 采用稳定作品 ID，自动文件名分组只提示复核。`same_label_different_hash` 标出同一组同一版本号对应不同字节的情况。
- `catalog.json` 含目录树、逐文件结果、级别、版本候选、重复组、异常和恢复建议。`index.json` 是授权内容的可检索段落表。`id` 由 SHA-256 前 16 位和段序组成，复核用完整哈希。异名同哈希只有一份段落，路径可多条。`files` 中未见的条目可能是缺件或路径受限，须手核。

## 检索和问答

```sh
python3 -B "$K" -w "$W" search --batch queries.json --role document -k 8
python3 -B "$K" -w "$W" search '"sample size"' --path 'papers/*' --version archive-B
python3 -B "$K" -w "$W" show ID --around 1
python3 -B "$K" -w "$W" diff papers/a.md papers/b.md
```

`queries.json` 是非空查询字符串数组，例如 `["样本量","Orion","exclusion criteria"]`。每次查询记录在 `search.jsonl`，含范围、排序、命中项和片段 ID。`--quiet` 只打印简表，`--width` 控制预览长度。`show --offset 0 --limit 16` 分页读取。`diff` 保留完整抽取文本差异并显示前 70 行。无抽取差异不能证明版面、图件和原始字节相同。

`rank.py` 仅对检索视图执行 Unicode 规范化。英文词、汉字双字、数量单位、编号、有限人工双语词表与英文字尾扩展分别匹配，按逆文档频率、饱和词频和段长打分。同文件的后续命中逐步降权，多版本不会被相似度合并。`meta:` 表示元数据，`~` 表示扩展，`score` 只在本次检索内排序。英文双引号限定规范化正文短语，核引则要求抽取原文逐字相同。标识符会收窄命中，零结果时拆开复杂编号与自然语言，另查标题、缩写和原语言。跨语言专业术语仍需 Agent 补译。

`extract.py` 对纯文本和 Markdown 给出行号，表格给记录行与物理行或工作表与单元格，JSON 给 Pointer，HTML 给文本块和起始行，XML 给节点路径，BibTeX/RIS 给条目，Word 给部件和段号，PPTX 给幻灯片和段号，PDF 给物理页和块或行。长段按约 1600 字拆分。文本上限 64 MiB，OOXML 展开总量上限 128 MiB。引擎转换可能折叠空白，工作表只取缓存值，正文抽取不能保证还原布局。校验定位按同一解析器版本进行，必要时保留页图、表头和原文核对说明。

### 论断账本

`claims.json` 是数组。每个原子论断一个唯一 `id`，保留问题到论断的映射。`refs` 引用检索或浏览得到的实际段 ID。可附 `path` 指定哈希一致的别名，`version`、`sha256`、`loc` 用于断言预期值，`start` 消除同段重复引文的歧义。`range` 是段内从零起、右侧不含的 Unicode 字符位置。冲突至少给两处不同证据，其余非充分状态写 `gap`。`supported/partial/conflict/missing/blocked/uncertain` 分别代表支持、部分支持、冲突、未找到、受阻、无法裁决。

```json
[{"id":"Q2.1","claim":"未能确定仪器型号","status":"missing","refs":[],"gap":"查过仪器名、型号和设备表。还缺观测站当日设备日志。"}]
```

`check` 重新哈希并按建库时代表格式重解析每个被引文件，拒绝错版、错路、位置不一致和拼接改写的引文。`audit case.json result.json --ledger claims.json` 另核实所有已哈希可用源和合同顶层键。复杂合同需人工逐层对照，日志成功不能代替证据语义判断。退出码 0 表示命令通过，1 表示复核或恢复有失败，2 表示调用或输入错误。`scan` 成功仍需查看逐文件状态。

## 有授权时恢复

计划示例 `[{"src":"copies/a.txt","dst":"set/W04.txt","reason":"登记册第 8 行指明目标路径"}]`。可追加完整 `sha256` 断言。恢复目的地用独立输出子目录。

```sh
python3 -B "$K" -w "$W" recover plan.json restored
python3 -B "$K" -w demo-rebuilt scan restored --policy "$W/restored-policy.json"
python3 -B "$K" -w demo-rebuilt search "Orion"
```

仅从已获准且哈希通过的实际文件复制，不覆盖。目标同哈希为已验证存在，异哈希为冲突。`changes.jsonl` 记录每次执行的源、目标、依据和结果。中断时先核查目标和残留再重试。撤回只处理日志证明由此次创建、且重新校验仍一致的副本。原始文件和预先存在的目标不动。恢复成功只表示字节一致，不能证明文件内容正确或可读。

每次恢复生成当前计划的 `restored-policy.json`，只列已复制核验或已存在且核验一致的目标。保留声明版号、原路径、来源和哈希。不同的计划会更新该映射，连续多次操作应分别归档。计划合并或遇到别名时手核管理身份、规范代表和新授权，避免将缺失版号自动嫁接给别名。另查目标目录的额外文件，不能把未列入本次计划的文件算作已移交。

## 维护和复验

运行 `python3 -B scripts/selftest.py /app/work/test`。脚本在指定目录下生成临时合成库，自测后自动移除该库。新增格式时在 `extract.py` 保持 loc、text 和告警语义；新增同义词时同步补充分歧与零结果测试。切换解析器、材料或授权范围后，重新建库与核引。问题反馈请提供脚本版本、脱敏的最小输入和预期定位。
