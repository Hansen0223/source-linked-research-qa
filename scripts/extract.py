"""Read-only extraction. Locators refer to the input, never to search rank."""
import csv
import io
import json
import posixpath
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path
from zipfile import ZipFile


class Record:
    def __init__(self):
        self.segments, self.meta, self.warnings = [], {}, []
        self.engine = "unsupported"

    def add(self, loc, value):
        # Keep literal interior whitespace. Long blocks retain a precise offset.
        value = str(value).strip()
        if not value:
            return
        start = 0
        while start < len(value):
            end = min(start + 1600, len(value))
            if end < len(value):
                cuts = list(re.finditer(r"[。？！\n]|[.!?]\s|\s", value[start+900:end]))
                if cuts:
                    end = start + 900 + cuts[-1].end()
            suffix = "" if len(value) <= 1600 else f" chars {start+1}-{end}"
            self.segments.append({"loc": loc + suffix, "text": value[start:end]})
            start = end

    def put(self, key, value):
        if value is not None and str(value).strip():
            self.meta.setdefault(key, str(value).strip()[:1000])

    def warn(self, text):
        if text not in self.warnings:
            self.warnings.append(text)


def _lines(a, b):
    return f"L{a}" if a == b else f"L{a}-L{b}"


def _text(s, rec, prefix="", markdown=False):
    lines = s.splitlines()
    start = None
    fence = ""
    for n, line in enumerate(lines + [""], 1):
        v = line.strip()
        isolated = markdown and re.match(r"^(?:#{1,6}\s|[|>]|[-*+]\s|\d+[.)]\s|~~~|\x60{3})", v)
        if start and (not v or isolated or len(line) > 1600):
            rec.add(prefix + _lines(start, n-1), "\n".join(lines[start-1:n-1]))
            start = None
        if not v:
            continue
        if isolated or len(line) > 1600:
            rec.add(prefix + _lines(n, n), line)
        elif start is None:
            start = n
        if markdown and v.startswith(("~~~", "```")):
            fence = "" if fence == v[:3] else v[:3]
        if not prefix and n <= 32 and not fence:
            match = re.match(r"(?i)^(title|author[s]?|doi|version|date|year|source|journal|标题|作者|版本|年份|来源)\s*[:：]\s*(.+)$", v)
            if match:
                key = match[1].lower()
                key = {"标题":"title","作者":"author","版本":"version","年份":"year","来源":"source"}.get(key, key)
                rec.put(key, match[2].strip("'\""))
            elif markdown and v.startswith("# "):
                rec.put("title", v[2:])


def _bib(s, rec, ris):
    rec.engine = "ris" if ris else "bibtex"
    lines = s.splitlines()
    starts = [i for i, line in enumerate(lines) if re.match(r"^\s*TY  -" if ris else r"^\s*@\w+\s*[{(]", line, re.I)]
    if not starts:
        rec.warn("No recognized bibliography entries; inspect raw text")
        return _text(s, rec)
    if starts[0] > 0:
        rec.add(_lines(1, starts[0]), "\n".join(lines[:starts[0]]))
    rec.meta["entries"] = len(starts)
    for i, (a,b) in enumerate(zip(starts, starts[1:] + [len(lines)]), 1):
        block = "\n".join(lines[a:b])
        rec.add(f"entry {i} " + _lines(a+1,b), block)
        if len(starts) == 1:
            if ris:
                for key, val in re.findall(r"(?m)^([A-Z0-9]{2})  - (.+)$", block):
                    name = {"DO":"doi","TI":"title","T1":"title","AU":"author","PY":"year"}.get(key)
                    if name:
                        rec.put(name, val)
            else:
                for key,val in re.findall(r'(?i)\b(title|doi|year|author)\s*=\s*[{"]([^}"]+)[}"]', block):
                    rec.put(key.lower(), val)


def _json(raw, rec, label="JSON"):
    """Validate first, then preserve original decimal precision and object text."""
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise json.JSONDecodeError("ambiguous repeated key", raw, 0)
        return obj

    obj = json.loads(raw, object_pairs_hook=unique)
    if isinstance(obj,dict) and label == "JSON":
        for key in ("title","author","authors","doi","year","version","source","date","id"):
            if isinstance(obj.get(key), (str,int,float)):
                rec.put(key, obj[key])
    decoder = json.JSONDecoder()
    def skip(i):
        while i < len(raw) and raw[i] in " \r\n\t":
            i += 1
        return i

    def emit(value, ptr, start):
        loc = label + " #" + ptr
        if not isinstance(value, (list,dict)):
            _,end = decoder.raw_decode(raw,start)
            if value is not None:
                rec.add(loc,value if isinstance(value,str) else raw[start:end])
            return end
        if (isinstance(value,dict) and 0 < len(value) <= 64
                and all(not isinstance(v,(dict,list)) for v in value.values())):
            _,end = decoder.raw_decode(raw,start)
            if end-start <= 1300 and "\\u" not in raw[start:end]:
                rec.add(loc,raw[start:end])
                return end
        i = skip(start+1)
        items = value.items() if isinstance(value,dict) else enumerate(value)
        for key,v in items:
            if isinstance(value,dict):
                _,i = decoder.raw_decode(raw,i)
                i = skip(skip(i)+1)
            path = ptr + "/" + str(key).replace("~","~0").replace("/","~1")
            i = skip(emit(v,path,i))
            if raw[i] == ",":
                i = skip(i+1)
        return i+1

    emit(obj,"",skip(0))


def _table(s, rec, sep):
    rec.engine = "csv" if sep == "," else "tsv"
    stream = io.StringIO(s, newline="")
    reader = csv.reader(stream, delimiter=sep, strict=True)
    rowno = 0
    while True:
        line = reader.line_num + 1
        start = stream.tell()
        try:
            cells = next(reader)
        except StopIteration:
            break
        except csv.Error as exc:
            rec.warn(f"Malformed record near L{line}: {exc}; remainder as text")
            rec.add(_lines(line,len(s.splitlines())), s[start:])
            break
        rowno += 1
        if rowno == 1:
            rec.meta["first_row"] = [v[:128] for v in cells[:64]]
        rec.add(f"row {rowno} " + _lines(line,reader.line_num), s[start:stream.tell()])
    rec.meta["rows"] = rowno


class _HTML(HTMLParser):
    breaks = set("p div section article header footer aside br hr ol ul li tr table blockquote pre dt dd figure figcaption h1 h2 h3 h4 h5 h6 title".split())
    hidden = {"script","style","template","noscript"}

    def __init__(self, rec):
        super().__init__(convert_charrefs=True)
        self.rec, self.buf, self.skip, self.n, self.title = rec, [], 0, 0, False

    def flush(self):
        v = re.sub(r"\s+", " ", "".join(self.buf)).strip()
        self.buf = []
        if v:
            self.n += 1
            self.rec.add(f"HTML block {self.n} L{self.line}", v)
            if self.title:
                self.rec.put("title", v)

    def handle_starttag(self, tag, attrs):
        if tag in self.hidden:
            self.skip += 1
        if self.skip:
            return
        if tag in self.breaks:
            self.flush()
        if tag in ("td","th") and self.buf:
            self.buf.append("\t")
        if tag == "title":
            self.title = True
        if tag == "meta":
            fields = dict(attrs)
            key = (fields.get("name") or "").lower()
            if key.startswith("citation_") or key == "author":
                self.rec.put(key.replace("citation_", ""), fields.get("content"))

    def handle_endtag(self, tag):
        if tag in self.hidden:
            self.skip = max(0,self.skip-1)
        if not self.skip and tag in self.breaks:
            self.flush()
        if tag == "title":
            self.title = False

    def handle_data(self, data):
        if not self.skip and data:
            if not self.buf and not data.strip():
                return
            if not self.buf:
                self.line = self.getpos()[0] + data[:len(data)-len(data.lstrip())].count("\n")
            self.buf.append(data)


def _tag(t):
    return t.rsplit("}",1)[-1]


def _xml(raw):
    if re.search(br"<!ENTITY\s", raw.replace(b"\0", b""), re.I):
        raise ValueError("XML entity declaration rejected")
    return ET.fromstring(raw)


def _nodes(root, rec, addr):
    tag = _tag(root.tag)
    for key, val in root.attrib.items():
        rec.add(addr + "/@" + _tag(key), val)
    if tag in {"p","title","article-title","td","caption","label","li"} or len(root) == 0:
        value = "".join(root.itertext())
        rec.add(addr, value)
        if tag in {"title","article-title"}:
            rec.put("title", value)
        if tag == "article-id" and root.get("pub-id-type") == "doi":
            rec.put("doi", value)
        return
    rec.add(addr + "/text()[1]",root.text or "")
    counts = {}
    for child in root:
        key = _tag(child.tag)
        counts[key] = counts.get(key,0) + 1
        path = f"{addr}/{key}[{counts[key]}]"
        _nodes(child, rec, path)
        if child.tail and child.tail.strip():
            rec.add(path + "/tail", child.tail)


def _decode(raw, rec):
    if raw.startswith((b"\xff\xfe",b"\xfe\xff")):
        rec.meta["encoding"] = "utf-16"
        return raw.decode("utf-16")
    if b"\0" in raw or re.search(br"[\x01-\x08\x0e-\x1a\x1c-\x1f]", raw[:4096]):
        raise ValueError("binary or unsupported encoding")
    try:
        text = raw.decode("utf-8-sig")
        rec.meta["encoding"] = "utf-8-sig" if raw.startswith(b"\xef\xbb\xbf") else "utf-8"
        return text
    except UnicodeDecodeError:
        text = raw.decode("gb18030")
        rec.meta["encoding"] = "gb18030"
        rec.warn("Inferred GB18030; verify encoding against source")
        return text


def _plain(raw, ext, rec):
    if ext in (".xml",".jats",".nxml",".rdf",".tei"):
        rec.engine = "xml"
        root = _xml(raw)
        return _nodes(root,rec, "/"+_tag(root.tag)+"[1]")
    s = _decode(raw,rec)
    if ext in (".json",".jsonl",".ndjson",".ipynb"):
        rec.engine = "jsonl" if ext in (".jsonl",".ndjson") else "json"
        if rec.engine == "json":
            try:
                _json(s,rec)
            except json.JSONDecodeError as exc:
                rec.warn(f"Invalid/ambiguous JSON ({exc.msg}); inspect raw text")
                rec.engine = "text"
                _text(s,rec)
        else:
            for i,line in enumerate(s.splitlines(),1):
                if line.strip():
                    try:
                        _json(line,rec,"L"+str(i))
                    except json.JSONDecodeError:
                        rec.warn(f"Invalid JSON on L{i}; inspect raw text")
                        rec.add(f"L{i}",line)
    elif ext in (".csv",".tsv",".tab"):
        _table(s,rec,"," if ext == ".csv" else "\t")
    elif ext in (".bib",".bibtex",".ris"):
        _bib(s,rec, ext == ".ris")
    elif ext in (".html",".htm",".xhtml"):
        rec.engine = "html"
        h = _HTML(rec)
        h.feed(s)
        h.close()
        h.flush()
    else:
        md = ext in (".md",".markdown",".mdown",".qmd",".rmd")
        rec.engine = "markdown" if md else "text"
        _text(s,rec,markdown=md)


def _walk(root, tag):
    return (node for node in root.iter() if _tag(node.tag) == tag)


def _runs(node):
    return "".join({"t": x.text or "", "tab":"\t", "br":"\n","cr":"\n"}.get(_tag(x.tag),"") for x in node.iter())


def _links(archive, part):
    parent,base = posixpath.split(part)
    linkfile = f"{parent}/_rels/{base}.rels"
    if linkfile not in archive.namelist():
        return {}
    return {e.get("Id"): posixpath.normpath(posixpath.join(parent,e.get("Target",""))).lstrip("/")
            for e in _xml(archive.read(linkfile)) if e.get("TargetMode") != "External"}


def _sheets(archive, rec):
    strings = []
    if "xl/sharedStrings.xml" in archive.namelist():
        strings = [_runs(s) for s in _walk(_xml(archive.read("xl/sharedStrings.xml")), "si")]
    part = "xl/workbook.xml"
    links = _links(archive,part)
    rec.meta["sheets"] = []
    for sheet in _walk(_xml(archive.read(part)), "sheet"):
        name = sheet.get("name","?")
        rec.meta["sheets"].append(name)
        rid = next((val for k,val in sheet.attrib.items() if _tag(k) == "id"),"")
        path = links.get(rid,"")
        if path not in archive.namelist():
            rec.warn(f"{name}: sheet target missing")
            continue
        if sheet.get("state","visible") != "visible":
            rec.warn(f"{name}: hidden sheet; check scope before citing")
        for n,row in enumerate(_walk(_xml(archive.read(path)),"row"),1):
            rownum = row.get("r",str(n))
            vals, coords = [], []
            for cell in _walk(row,"c"):
                tp = cell.get("t")
                value = next((node.text or "" for node in _walk(cell,"v")), "")
                if tp == "s":
                    if not value.isdigit() or int(value) >= len(strings):
                        rec.warn(f"{name} row {rownum}: shared string missing")
                        continue
                    value = strings[int(value)]
                elif tp == "inlineStr":
                    value = _runs(cell)
                if any(True for _ in _walk(cell,"f")):
                    rec.warn("Formula cells: cached values only, not recomputed; missing caches omitted")
                if value:
                    vals.append(value)
                    coords.append(cell.get("r","?"))
            if vals:
                rec.add(f"{name}!row {rownum} " + ",".join(coords),"\t".join(vals))


def _office(path, rec):
    with ZipFile(path) as archive:
        names = set(archive.namelist())
        if sum(info.file_size for info in archive.infolist()) > 128 * 1024**2:
            raise ValueError("OOXML expanded size exceeds 128 MiB")
        if "docProps/core.xml" in names:
            try:
                for e in _xml(archive.read("docProps/core.xml")):
                    key = _tag(e.tag)
                    rec.put("author" if key == "creator" else key, e.text)
            except (ValueError, ET.ParseError):
                rec.warn("Unreadable Office properties")
        if "word/document.xml" in names:
            rec.engine = "docx"
            extras = sorted(f for f in names if re.fullmatch(r"word/(header\d+|footer\d+|footnotes|endnotes)\.xml",f))
            for part in ["word/document.xml"] + extras:
                doc = _xml(archive.read(part))
                for i,p in enumerate(_walk(doc,"p"),1):
                    rec.add(f"{part} ¶{i}", _runs(p))
        elif "xl/workbook.xml" in names:
            rec.engine = "xlsx"
            _sheets(archive,rec)
        elif "ppt/presentation.xml" in names:
            rec.engine = "pptx"
            part = "ppt/presentation.xml"
            links = _links(archive,part)
            for i,slide in enumerate(_walk(_xml(archive.read(part)), "sldId"),1):
                rid = next((v for k,v in slide.attrib.items() if k.endswith("}id")),"")
                target = links.get(rid,"")
                if target not in names:
                    rec.warn(f"Slide {i}: missing relationship or slide")
                    continue
                before = len(rec.segments)
                for j,p in enumerate(_walk(_xml(archive.read(target)),"p"),1):
                    rec.add(f"slide {i} ¶{j}",_runs(p))
                if before == len(rec.segments):
                    rec.warn(f"Slide {i}: no extractable text; inspect images")
        else:
            rec.warn("Unrecognized ZIP container; no members extracted")


def _pdf(path, rec):
    errors = []
    try:
        try:
            import pymupdf as fitz
        except ImportError:
            import fitz
        with fitz.open(str(path)) as pdf:
            rec.engine = "PyMuPDF"
            if pdf.needs_pass:
                rec.warn("Encrypted PDF: text unavailable")
                return
            rec.meta["pages"] = len(pdf)
            for key in ("author","title","subject","keywords","creationDate","modDate"):
                rec.put(key, (pdf.metadata or {}).get(key))
            for i,page in enumerate(pdf,1):
                before = len(rec.segments)
                try:
                    for n, block in enumerate(page.get_text("blocks", sort=True),1):
                        if block[6] == 0:
                            rec.add(f"p{i} block {n}",block[4])
                except Exception as exc:
                    rec.warn(f"p{i}: {type(exc).__name__}")
                if len(rec.segments) == before:
                    rec.warn(f"p{i}: no extractable text; inspect/OCR separately")
            if rec.segments:
                return
        errors.append("PyMuPDF: no text")
    except Exception as exc:
        errors.append(f"PyMuPDF: {type(exc).__name__}")
        if rec.segments:
            rec.warn("Partial PDF: " + errors[-1])
            return
    # An alternate parser may recover a damaged text layer; retry only if empty.
    poppler = shutil.which("pdftotext")
    if poppler:
        try:
            data = subprocess.run([poppler,"-layout","-enc","UTF-8",str(path.resolve()),"-"],
                                  capture_output=True,timeout=45,check=True)
            pages = data.stdout.decode("utf-8").split("\f")
            if pages and not pages[-1].strip():
                pages.pop()
            rec.engine = "pdftotext"
            rec.meta["pages"] = len(pages)
            for i,page in enumerate(pages,1):
                _text(page,rec,f"p{i} ")
                if not page.strip():
                    rec.warn(f"p{i}: no extractable text; inspect/OCR separately")
            if data.stderr.strip():
                rec.warn("pdftotext reported diagnostics; verify against page images")
            if rec.segments:
                return
            errors.append("pdftotext: no text")
        except Exception as exc:
            errors.append(f"pdftotext: {type(exc).__name__}")
    for module in ("pypdf","PyPDF2"):
        try:
            reader = __import__(module).PdfReader(str(path))
            if reader.is_encrypted:
                rec.warn("Encrypted PDF: text unavailable")
                return
            rec.engine = module
            rec.meta["pages"] = len(reader.pages)
            for key in ("title","author","subject"):
                rec.put(key,getattr(reader.metadata,key,None))
            for i,page in enumerate(reader.pages,1):
                try:
                    text = page.extract_text() or ""
                    _text(text,rec,f"p{i} ")
                    if not text.strip():
                        rec.warn(f"p{i}: no extractable text; inspect/OCR separately")
                except Exception as exc:
                    rec.warn(f"p{i}: {type(exc).__name__}")
            if rec.segments:
                return
            errors.append(f"{module}: no text")
        except Exception as exc:
            errors.append(f"{module}: {type(exc).__name__}")
    rec.warn("PDF text unavailable. " + ", ".join(errors))


def extract(path: Path, format_name=None) -> dict:
    """Parse one permitted regular file. Never treat an empty extraction as evidence."""
    rec = Record()
    path = Path(path)
    ext = Path(format_name or path).suffix.lower()
    try:
        with path.open("rb") as stream:
            header = stream.read(1024)
        if header.lstrip().startswith(b"%PDF-") or ext == ".pdf":
            _pdf(path,rec)
        elif header.startswith(b"PK\x03\x04") or ext in (".docx",".xlsx",".pptx"):
            _office(path,rec)
        elif path.stat().st_size > 64 * 1024**2:
            rec.warn("Text file exceeds 64 MiB; partition with line offsets before retry")
        else:
            _plain(path.read_bytes(),ext,rec)
    except Exception as exc:
        rec.warn(f"Extraction {'partial' if rec.segments else 'failed'}: {type(exc).__name__}: {str(exc)[:150]}")
    if not rec.segments:
        rec.warn("No extractable text")
    return vars(rec)
