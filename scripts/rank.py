"""Lexical candidates for a permission-filtered, content-deduplicated library.

Matching never edits the citable passage. Double quotes constrain the body to
a normalized literal. Labels 'meta:' and '~' mean metadata and query expansion,
respectively. Neither a high score nor a literal match proves a scientific claim.
"""
import math
import re
import unicodedata
from collections import Counter

_HAN = r"\u3400-\u9fff\uf900-\ufaff"
_LAT = r"a-z\u00c0-\u02af\u0370-\u052f"
_NUM = r"[+-]?\d+(?:\.\d+)?(?:e[+-]?\d+)?"
_DOI = r"10\.\d{4,9}/[-._;()/a-z0-9:]+"
_TOKEN = re.compile(
    rf"{_DOI}|[{_HAN}]+|[{_LAT}][{_LAT}\d]*(?:\.\d+)*|{_NUM}|%|°c"
)
_MEASURE = re.compile(
    rf"(?<![{_LAT}0-9.])({_NUM})\s*"
    rf"(%|°c|[fpnμumck]?g|[pnμumck]?m|[μum]?l|[μum]?mol|min|h|ms|s|hz|kpa|mpa)"
    rf"(?:\s*/\s*([μum]?l|kg|min|h|s))?(?![{_LAT}0-9])"
)
_STOP = set("""
a an the what where when which who whose why how any some there here it they we
you your this these that those in on of for from at to with by about into as or
and if is are was were be been being do did does have has had can could would
should may will please tell me show give find list based according using use
used reported report research study studies article paper papers files file
document documents answer evidence cited cite question library results
""".split())
_SKIP = re.compile(
    r"请问|请帮我|请给出|请列出|请说明|请提供|请找出|请比较|请|能否|可否|是否|"
    r"有没有|哪些|什么|如何|多少|几个|为什么|为何|哪里|哪个|怎样|哪篇|关于|"
    r"文献中|论文中|资料中|文件中|知识库中|知识库|研究中|这篇|该文|这项|研究|文件|论文|资料|文献|"
    r"回答|给出|查找|检索|证据|依据|显示|指出|报告了|提到|[的了是吗和与或在]"
)

# Small, transparent recall aids. Expand only when the query contains one
# member; shared labels do not imply scientific or bibliographic equivalence.
_GROUPS = (
    ("样本量", "样本数", "sample size", "n="),
    ("置信区间", "confidence interval", "ci"),
    ("标准差", "standard deviation", "sd"),
    ("温度", "temperature"), ("浓度", "concentration"),
    ("准确率", "accuracy"), ("数据集", "dataset", "datasets"),
    ("实验方法", "方法", "methods", "method"), ("局限", "limitations"),
    ("结论", "conclusions", "conclusion"), ("摘要", "abstract"),
    ("作者", "author", "authors"), ("标题", "题名", "title"),
    ("关键词", "keywords"), ("版本", "version", "revision"),
    ("撤稿", "撤回", "retracted", "retraction"),
    ("更正", "勘误", "erratum", "corrigendum", "correction"),
    ("预印本", "preprint"), ("补充材料", "supplementary", "supplement"),
    ("重复", "副本", "duplicate"), ("别名", "alias", "aliases"),
    ("权限", "permission", "access"), ("来源", "source", "provenance"),
)


def _norm(s):
    s = unicodedata.normalize("NFKC", s).casefold()
    s = re.sub("[‐‑‒–—−]", "-", s).replace("\u00ad", "")
    s = re.sub(r"(?<=[a-zα-ω])-(?=\d)", "", s)
    s = re.sub(r"(?<![a-z0-9])n\s*=\s*(?=\d)", "n=", s)
    return " ".join(s.split())


def _tokens(s, singles=()):
    for match in _TOKEN.finditer(s):
        t = match[0]
        if "\u3400" <= t[0] <= "\ufaff":
            for i in range(len(t) - 1):
                yield t[i:i+2]
            if singles:
                yield from (c for c in t if c in singles)
        else:
            yield t.rstrip(".,;:)") if t.startswith("10.") and "/" in t else t
    for m in _MEASURE.finditer(s):
        yield m[1] + m[2] + ("/" + m[3] if m[3] else "")


def _literal(term):
    # Prevent "IL6" matching "IL60", but allow adjacency to Han characters.
    left = rf"(?<![{_LAT}\d])" if re.match(rf"[{_LAT}\d]", term[0]) else ""
    right = rf"(?![{_LAT}\d])" if re.match(rf"[{_LAT}\d]", term[-1]) else ""
    return re.compile(left + re.escape(term) + right)


def _plan(q):
    quoted = [s.strip() for s in re.findall(r'"([^"]+)"', q) if s.strip()]
    clean = _SKIP.sub(" ", q)
    singles = set(re.findall(rf"(?<![{_HAN}])[{_HAN}](?![{_HAN}])", clean))
    singles.difference_update("本该此有中为由从将要用及等于被上到把")
    terms = dict.fromkeys((t for t in _tokens(clean, singles)
                           if t not in _STOP and (len(t) > 1 or not t.isascii()
                                                  or t.isdigit() or t == "%")), 1.0)
    phrases = {s: _literal(s) for s in quoted}
    for s in quoted:
        terms[s] = 2.0
    for group in _GROUPS:
        if any(_literal(t).search(q) for t in group):
            for t in group:
                phrases[t] = _literal(t)
                terms.setdefault(t, 1.2 if phrases[t].search(q) else 0.45)
    # Treat distinctive accession / article identifiers as disjunctive anchors.
    ids = {t for t in terms if re.fullmatch(_DOI, t) or
           (re.fullmatch(r"[a-z]+\d+[a-z0-9]*", t) and
            not re.fullmatch(r"(?:v|p|fig|table|s|r|q|h)\d+", t))}
    for t in ids:
        terms[t] = 2.4
    if len(terms) > 1:
        for ext in ("pdf", "md", "txt", "csv", "docx", "xlsx", "json", "html"):
            if ext not in quoted:
                terms.pop(ext, None)
    for t in list(terms):
        if re.fullmatch("[a-z]{5,}", t) and terms[t] >= 1 and not t.endswith(("is", "ss", "us")):
            alt = t[:-1] if t.endswith("s") else t + "s"
            terms.setdefault(alt, 0.55)
        if re.fullmatch(_MEASURE, t):
            terms[t] = 2.0
    return terms, phrases, quoted, singles, ids


def rank(rows, query, k=10):
    """Return up to k ranked copies. Scores are local to this query and corpus."""
    q = _norm(query)
    if not q or k <= 0:
        return []
    terms, phrases, quoted, singles, ids = _plan(q)
    if not terms:
        return []

    def collect(s):
        counts = Counter()
        length = 0
        for t in _tokens(s, singles):
            length += 1
            if t in terms:
                counts[t] += 1
        for t, pattern in phrases.items():
            if t not in counts and pattern.search(s):
                counts[t] = 1
        return counts, length

    versions = {t for t in terms if re.fullmatch(r"v\d+(?:\.\d+)*", t)}
    measure = _MEASURE.fullmatch(q)
    quantity = (measure[1] + measure[2] + ("/" + measure[3] if measure[3] else "")
                if measure else None)
    by_doc, pending, freq = {}, [], Counter()
    n = total = 0
    for i, row in enumerate(rows):
        doc = row["sha256"] or row["path"]
        if doc not in by_doc:
            fields = [row["title"], row["path"], row["family"], row["version"],
                      *row["aliases"]]
            by_doc[doc] = collect(_norm(" | ".join(str(f) for f in fields)))[0]
        meta = by_doc[doc]
        body = _norm(row["text"])
        counts, length = collect(body)
        n += 1
        total += length
        keys = counts.keys() | meta.keys()
        if not keys or (ids and ids.isdisjoint(keys)) or (quantity and quantity not in keys):
            continue
        if any(not phrases[t].search(body) for t in quoted):
            continue
        freq.update(keys)
        pending.append((i, row, doc, counts, meta, length))

    weights = {t: w * (0.45 + math.log((n + 1) / (freq[t] + 0.5)))
               for t, w in terms.items()}
    candidates = []
    meta_only = set()
    for i, row, doc, counts, meta, length in pending:
        if not counts:
            if doc in meta_only:
                continue
            meta_only.add(doc)
        norm = 0.6 + 0.6 * min(4, length * n / max(total, 1))
        # Fixed term order avoids platform-specific set iteration and tie drift.
        score = 0.0
        labels = []
        for term, weight in weights.items():
            tf = counts[term]
            if tf or term in meta:
                label = ("~" if terms[term] < 1 else "") + term
                labels.append(label if tf else "meta:" + label)
                score += weight * (2.2 * tf / (tf + norm) if tf else 0.24)
        if not counts:
            score *= 0.6
        if versions and (versions.intersection(meta) or versions.intersection(counts)):
            score *= 2.25
        candidates.append((score, i, doc, dict(row, matched=labels)))

    # Interleave independent files; a weak match never gets a fixed top slot.
    # Preserve conflicting passages and parallel versions even when text repeats.
    candidates.sort(key=lambda x: (-x[0], x[1]))
    seen = Counter()
    ranked = []
    for score, i, doc, row in candidates:
        priority = score / (1 + 0.45 * seen[doc])
        seen[doc] += 1
        row["score"] = round(priority, 6)
        ranked.append((-priority, i, row))
    return [row for _, _, row in sorted(ranked)[:k]]
