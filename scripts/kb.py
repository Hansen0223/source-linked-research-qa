"""Source-linked research QA. No network, no modifications to library contents."""
import argparse
import collections
import difflib
import fnmatch
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
from datetime import datetime, timezone

from extract import extract
from rank import rank

def load(p):
    return json.loads(Path(p).read_text(encoding='utf-8-sig'))

def emit(data):
    print(json.dumps(data, ensure_ascii=False, indent=2, default=str))

def save(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix+'.tmp')
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2, default=str)+'\n', encoding='utf-8')
    temp.replace(path)

def digest(p):
    h = hashlib.sha256()
    with p.open('rb') as src:
        for buf in iter(lambda:src.read(1048576), b''):
            h.update(buf)
    return h.hexdigest()

def link(p):
    return p.is_symlink() or (p.exists() and bool(getattr(p.lstat(), 'st_file_attributes', 0) & 1024))

def inside(root, name):
    name = str(name).replace('\\','/')
    if not name or ':' in name or any(s in ('','.','..') for s in name.split('/')):
        raise ValueError('unsafe relative path: '+name)
    p = root
    for part in name.split('/'):
        p /= part
        if link(p):
            raise ValueError('link: '+name)
    p.resolve().relative_to(root.resolve())
    return p

def source(root, name):
    p = inside(root, name)
    if not p.is_file():
        raise ValueError('not a regular file: '+name)
    return p

def matches(path, patterns):
    return any(fnmatch.fnmatchcase(path, s) or (s.startswith('**/') and fnmatch.fnmatchcase(path,s[3:]))
               for s in patterns)

def policy(raw):
    if not isinstance(raw,dict) or set(raw)-{'include','deny','files','max_mib','skip_dirs'}:
        raise ValueError('unknown policy key')
    def check_name(s):
        if not s or '\\' in s or ':' in s or any(v in ('','.','..') for v in s.split('/')):
            raise ValueError('use relative POSIX paths without ./ or trailing slash: '+s)
    for k in ('include','deny','skip_dirs'):
        if k in raw and (not isinstance(raw[k],list) or not all(isinstance(s,str) for s in raw[k])):
            raise ValueError(k+' must be an array of glob strings')
        for s in raw.get(k,[]):
            check_name(s)
    if not isinstance(raw.get('files',{}),dict):
        raise ValueError('files must map exact paths to objects')
    for name,fields in raw.get('files',{}).items():
        check_name(name)
        if not isinstance(fields,dict) or set(fields)-{'role','version','family','title','source','canonical','note','metadata','access','sha256'}:
            raise ValueError('unknown fields: '+name)
        if fields.get('access','read') not in ['read','deny','inventory']:
            raise ValueError('unknown access: '+name)
        for key in ('version','family','source','title','note','sha256'):
            if key in fields and not isinstance(fields[key],str):
                raise ValueError('expected string for '+key+' at '+name)
        if fields.get('role','document') not in ('document','admin','metadata','request','background'):
            raise ValueError('unknown role: '+name)
    return raw

def visit(root, config, dirs, issues):
    def walk(base):
        rel = base.relative_to(root).as_posix()
        try:
            children = sorted(base.iterdir(), key=lambda p:p.name)
            dirs.append({'path':rel,'entries':len(children),'mode':stat.filemode(base.stat().st_mode)})
        except OSError as exc:
            issues.append([rel, type(exc).__name__,'check directory access, rerun in a fresh workspace'])
            return
        for p in children:
            name = p.relative_to(root).as_posix()
            info = {'path':name,'type':p.suffix.lower().lstrip('.') or 'unknown','directory':str(PurePosixPath(name).parent)}
            rule = config.get('files',{}).get(name,{})
            if matches(name,config.get('skip_dirs',[])) or matches(name,config.get('deny',[])) or rule.get('access')=='deny':
                yield dict(info, status='denied', access='denied_by_scope')
                continue
            try:
                if link(p):
                    yield dict(info, status='skipped_link', access='not_followed')
                elif p.is_dir():
                    if rule.get('access')=='inventory':
                        yield dict(info,type='directory',status='inventory_only',access='inventory')
                    else:
                        yield from walk(p)
                elif not matches(name, config.get('include',['*'])):
                    yield dict(info, status='excluded', access='outside_scope')
                elif not p.is_file():
                    yield dict(info, status='not_regular',access='skipped')
                else:
                    s = p.stat()
                    info.update(mode=stat.filemode(s.st_mode), bytes=s.st_size,
                                mtime_utc=datetime.fromtimestamp(s.st_mtime,timezone.utc).isoformat(),
                                access=rule.get('access','read'))
                    if info['access']=='inventory':
                        info.pop('mode')
                        info.pop('mtime_utc')
                        yield dict(info, status='inventory_only')
                    elif s.st_size>config.get('max_mib',128)*1048576:
                        yield dict(info, status='oversize')
                    else:
                        h = digest(p)
                        if rule.get('sha256') and rule['sha256'].lower()!=h:
                            yield dict(info,sha256=h,status='hash_mismatch')
                        else:
                            yield dict(info,sha256=h,status='hashed')
            except OSError as exc:
                yield dict(info,access='read_failed',status=type(exc).__name__)
    yield from walk(root)

def guess(name):
    stem = PurePosixPath(name).stem
    match = re.search(r'(?i)(?<![a-z0-9])(?:v(?:er(?:sion)?)?[\s_-]*\d+(?:\.\d+)*|rev[\s_-]*\d+|draft|final|修订版?|初稿|终稿|第\d+版)(?![a-z0-9])',stem)
    hint = match[0] if match else ''
    family = re.sub(r'[\s_.()-]+',' ',stem.replace(hint,'')).casefold().strip()
    return family or stem, hint

def split_records(blocks):
    for index, block in enumerate(blocks,1):
        text = block['text']
        if not text.strip():
            continue
        loc = str(block['loc'])
        if len(text)<=1800:
            yield index,loc,text
            continue
        for start in range(0,len(text),1540):
            end = min(len(text),start+1800)
            yield index, f'{loc} [chars {start}:{end}]',text[start:end]
            if end==len(text):
                break

def build(root, config):
    dirs, issues = [], []
    files = list(visit(root,config,dirs,issues))
    recovery = {'denied':'obtain authorization first','excluded':'review scope first',
                'skipped_link':'provide permitted regular copy','oversize':'review limit and resource budget',
                'inventory_only':'obtain read permission first','hash_mismatch':'check expected hash and restore from verified copy'}
    by_hash = collections.defaultdict(list)
    for item in files:
        name = item['path']
        rule = config.get('files',{}).get(name,{})
        if item['status']!='hashed':
            item['recovery'] = recovery.get(item['status'],'check permissions and format, rerun')
            continue
        family,hint = guess(name)
        item.update(role=rule.get('role','document'), family=rule.get('family',family),
                    family_basis='policy' if 'family' in rule else 'filename_candidate',
                    version=rule.get('version') or 'unknown', version_hint=hint,
                    source=rule.get('source') or name, note=rule.get('note',''),
                    declared_metadata=rule.get('metadata',{}), preferred=rule.get('canonical') is True)
        by_hash[item['sha256']].append(item)
    missing = sorted(set(config.get('files',{}))-{i['path'] for i in files})
    for m in missing:
        issues.append([m,'not_observed','check manifest path, authorization or missing item'])
    rows, groups = [], []
    for h, group in by_hash.items():
        group.sort(key=lambda f:(not f['preferred'],f['path']))
        if sum(i['preferred'] for i in group)>1:
            issues.append([h,'multiple preferred paths','resolve against control record'])
        main = group[0]
        names = [i['path'] for i in group]
        if len(group)>1:
            groups.append({'sha256':h,'representative':names[0],'paths':names,
                           'basis':'explicit' if main['preferred'] else 'lexical, no authority implied'})
        parsed = {'segments':[], 'engine':'none','meta':{},'warnings':[]}
        try:
            p = source(root,main['path'])
            parsed = extract(p)
            if digest(p)!=h:
                raise ValueError('file changed during parse')
            parts = list(split_records(parsed['segments']))
        except Exception as exc:
            parsed = dict(engine='error',meta={},warnings=[type(exc).__name__+': '+str(exc)[:240]])
            parts = []
        for f in group:
            rule = config.get('files',{}).get(f['path'],{})
            f.update(representative=main['path'], title=rule.get('title') or str(parsed['meta'].get('title') or PurePosixPath(f['path']).stem),
                     extracted=parsed['meta'], warnings=parsed['warnings'], engine=parsed['engine'], chunks=len(parts),
                     status='indexed' if parts else 'unreadable')
            if not parts or f['warnings']:
                f['recovery']='inspect parsing warnings, recover original or verify page rendering/OCR before citing gaps'
        for j,(seq,loc,content) in enumerate(parts,1):
            rows.append(dict(id=h[:16]+f'-{j}',sha256=h,seq=seq,path=main['path'],loc=loc,text=content,
                             version=main['version'],family=main['family'],title=main['title'],aliases=names[1:],role=main['role']))
    families = collections.defaultdict(list)
    for item in files:
        if 'family' in item:
            families[item['family']].append({k:item[k] for k in ('path','sha256','version','version_hint','family_basis','note')})
    relations = []
    for f,items in families.items():
        if len({a['sha256'] for a in items})<2:
            continue
        conflicted = sorted({i['version'] for i in items if i['version']!='unknown' and len({s['sha256'] for s in items if s['version']==i['version']})>1})
        relations.append(dict(family=f,members=items,same_label_different_hash=conflicted,
                              status='review against supplied records; byte differences alone do not establish revision order'))
    counts = dict(collections.Counter(i['status'] for i in files))
    return dict(files=files,directories=dirs,duplicates=groups,version_candidates=relations,issues=issues,
                rules=config,summary=dict(counts=counts,unique_hashed=len(by_hash),chunks=len(rows),
                warnings=sum(bool(i.get('warnings')) for i in files),dir_count=len(dirs),
                issues=len(issues),duplicate_sets=len(groups),version_sets=len(relations))), rows

def records(w):
    return load(w/'catalog.json'),load(w/'index.json')

def scan(w,a):
    if (w/'catalog.json').exists() or (w/'root.json').exists():
        raise ValueError('use a fresh workspace to avoid mixing snapshots')
    if link(a.root) or not a.root.is_dir():
        raise ValueError('root must be a real directory')
    root = a.root.resolve()
    if w.is_relative_to(root):
        raise ValueError('choose a workspace outside input')
    cfg = policy(load(a.policy) if a.policy else {})
    book,rows = build(root,cfg)
    save(w/'root.json',str(root))
    save(w/'catalog.json',book)
    save(w/'index.json',rows)
    emit(book['summary'])

def pick(book,rows,pattern=None,role=None,version=None):
    if not any((pattern,role,version)):
        return rows
    eligible = collections.defaultdict(list)
    for f in book['files']:
        if (f['status']=='indexed' and (not pattern or matches(f['path'],pattern))
            and (not role or f['role'] in role) and (not version or f['version']==version)):
            eligible[f['sha256']].append(f)
    out = []
    for r in rows:
        opts = eligible[r['sha256']]
        if not opts:
            continue
        opts.sort(key=lambda f:(f['path']!=r['path'],f['path']))
        out.append(dict(r,**{k:opts[0][k] for k in ('version','family','path','title','role')},
                        aliases=[o['path'] for o in opts[1:]]))
    return out

def search(w,a):
    book,rows = records(w)
    bag = pick(book,rows,a.path,a.role,a.version)
    queries = load(a.batch) if a.batch else [a.query]
    if not isinstance(queries,list) or not all(isinstance(q,str) and q.strip() for q in queries):
        raise ValueError('give a query or a JSON list of query strings')
    report = []
    for q in queries:
        hits = rank(bag,q,k=a.k)
        data = dict(query=q,eligible_chunks=len(bag),scope=dict(path=a.path,role=a.role,version=a.version),
                    k=a.k,candidates=hits)
        report.append(data)
        if not a.quiet:
            emit(dict(query=q,count=len(hits),hits=[{**{key:r[key] for key in ('id','path','loc','version','role','score','matched')},
                      'preview':r['text'][:a.width]} for r in hits]))
    with (w/'search.jsonl').open('a',encoding='utf-8') as f:
        for item in report:
            compact = dict(item,candidates=[{k:h[k] for k in ('id','path','score','matched')} for h in item['candidates']])
            f.write(json.dumps(compact,ensure_ascii=False)+'\n')
    if a.quiet:
        emit([{'query':i['query'],'ids':[r['id'] for r in i['candidates']]} for i in report])

def show(w,a):
    book,rows=records(w)
    if a.path:
        rows=pick(book,rows,a.path)
    if a.ids:
        selected=set()
        for i,row in enumerate(rows):
            if row['id'] in a.ids:
                selected.update(j for j in range(max(0,i-a.around),min(len(rows),i+a.around+1)) if rows[j]['sha256']==row['sha256'])
        rows=[rows[i] for i in sorted(selected)]
    emit(dict(total=len(rows),records=rows[a.offset:a.offset+a.limit]))

def compare(w,a):
    book,rows=records(w)
    def lines(name):
        body = [s for r in rows if name in [r['path']]+r['aliases'] for s in r['text'].splitlines()]
        if not body:
            raise ValueError('missing or unreadable: '+name)
        return body
    diff = list(difflib.unified_diff(lines(a.left),lines(a.right),fromfile=a.left,tofile=a.right,n=2,lineterm=''))
    info=dict(left=a.left,right=a.right,diff=diff,meaning='extracted text, review dates and authority separately')
    save(w/('diff-'+hashlib.sha256(json.dumps([a.left,a.right]).encode()).hexdigest()[:12]+'.json'),info)
    emit(dict(info,diff=diff[:a.limit],total=len(diff)))

def getfile(root,book,name,expected=None):
    f=next((i for i in book['files'] if i['path']==name),None)
    if not f or f['status'] not in ('indexed','unreadable'):
        raise ValueError('not readable within scope: '+str(name))
    if expected and f['sha256']!=expected:
        raise ValueError('unexpected hash: '+name)
    p=source(root,name)
    if digest(p)!=f['sha256']:
        raise ValueError('source drift: '+name)
    return f,p

def recover(w,a):
    # Only into a new output subtree. Existing files, even exact duplicates, are never replaced.
    root=Path(load(w/'root.json'))
    out=a.out.resolve()
    if link(a.out) or out.is_relative_to(root) or root.is_relative_to(out):
        raise ValueError('separate recovery from input')
    book=load(w/'catalog.json')
    plan=load(a.plan)
    if not isinstance(plan,list) or not plan:
        raise ValueError('expected nonempty list')
    log=[]
    restored={}
    for op in plan:
        entry=dict(request=op)
        try:
            if not op.get('reason','').strip():
                raise ValueError('give authority and reason')
            f,p=getfile(root,book,op['src'],op.get('sha256'))
            target=inside(out,op['dst'])
            if target.relative_to(out).as_posix()!=op['dst'] or any(c in op['dst'] for c in '*?['):
                raise ValueError('use literal relative POSIX destination paths without glob characters')
            if op['dst'] in restored:
                raise ValueError('duplicate target in plan; resolve authority explicitly')
            entry.update(sha256=f['sha256'],bytes=f['bytes'])
            if target.exists():
                entry['status']='verified_existing' if target.is_file() and digest(target)==f['sha256'] else 'conflict'
                if entry['status']=='conflict':
                    entry['recovery']='review destination; choose another name explicitly'
            else:
                target.parent.mkdir(exist_ok=True,parents=True)
                with p.open('rb') as src, target.open('xb') as dst:
                    shutil.copyfileobj(src,dst)
                if digest(target)!=f['sha256']:
                    raise ValueError('copy checksum failed')
                entry.update(status='copied_verified',undo='remove only this newly created copy after hash confirmation')
            if entry['status'] in ('copied_verified','verified_existing'):
                rule=dict(book['rules'].get('files',{}).get(op['src'],{}))
                rule.update(sha256=f['sha256'],source=f['source'],role=f['role'],title=f['title'])
                rule['note']=' | '.join(t for t in (f['note'],'copied from '+f['path'],op['reason']) if t)
                restored[op['dst']]=rule
        except Exception as e:
            entry.update(status='failed',error=str(e),recovery='inspect scope, residual copy and hash; retry to fresh path')
        log.append(entry)
        with (w/'changes.jsonl').open('a',encoding='utf-8') as sink:
            sink.write(json.dumps(entry,ensure_ascii=False)+'\n')
    emit(log)
    save(w/'restored-policy.json',dict(files=restored,include=sorted(restored)))
    return int(any(o['status'] in ('failed','conflict') for o in log))

def verify(w,ledger):
    root=Path(load(w/'root.json'))
    book,rows=records(w)
    index={r['id']:r for r in rows}
    cache={}
    errors=[]
    checked=[]
    seen=set()
    def cite(ref):
        r=index[ref['id']]
        name=ref.get('path',r['path'])
        if name not in [r['path']]+r['aliases']:
            raise ValueError('path mismatch')
        if name not in cache:
            f,p=getfile(root,book,name,r['sha256'])
            parts=list(split_records(extract(p,format_name=r['path'])['segments']))
            cache[name]=(f,parts)
        f,parts=cache[name]
        j=int(r['id'].rsplit('-',1)[1])-1
        seq,loc,text=parts[j]
        if (loc,text,seq)!=(r['loc'],r['text'],r['seq']):
            raise ValueError('loc or text changed')
        quote=ref['quote']
        if not isinstance(quote,str) or not quote.strip() or quote not in text:
            raise ValueError('quote must be an exact nonempty substring')
        start=ref.get('start',text.index(quote))
        if not isinstance(start,int) or start<0 or text[start:start+len(quote)]!=quote:
            raise ValueError('quote offset mismatch')
        if any(key in ref and ref[key]!=val for key,val in
               (('loc',loc),('sha256',f['sha256']),('version',f['version']))):
            raise ValueError('metadata mismatch')
        return dict(id=r['id'],path=name,sha256=f['sha256'],loc=loc,quote=quote,range=[start,start+len(quote)],
                    role=f['role'],version=f['version'],version_basis=f['note'],source=f['source'],
                    engine=f['engine'],warnings=f['warnings'])
    if not isinstance(ledger,list) or not ledger:
        raise ValueError('ledger must be a nonempty list')
    for item in ledger:
        ident=item.get('id') if isinstance(item,dict) else None
        try:
            if not ident or ident in seen or not item['claim'].strip():
                raise ValueError('unique claim id and text required')
            seen.add(ident)
            status=item['status']
            if status not in ('supported','partial','conflict','missing','blocked','uncertain'):
                raise ValueError('unknown claim status')
            cites=[cite(ref) for ref in item.get('refs',[])]
            if status in ('supported','partial','conflict') and not cites:
                raise ValueError('no supporting evidence')
            if status=='conflict' and len({(c['id'],c['quote']) for c in cites})<2:
                raise ValueError('conflict needs two distinct passages')
            if status!='supported' and not item.get('gap','').strip():
                raise ValueError('explain gap and recovery')
            checked.append(dict(item,refs=cites))
        except Exception as e:
            errors.append({'id':ident,'error':type(e).__name__+': '+str(e)})
    return dict(ok=not errors,errors=errors,claims=checked,
                scope='identity, bytes, anchors and quote consistency only; semantic support requires review')

def check(w,a):
    result=verify(w,load(a.ledger))
    save(w/'checked.json',result)
    emit({k:v for k,v in result.items() if k!='claims'}|{'checked':len(result['claims'])})
    return int(not result['ok'])

def contract_keys(spec):
    if isinstance(spec,list):
        def key(obj):
            if isinstance(obj,str):
                return obj
            if isinstance(obj,dict):
                return obj.get('name') or obj.get('key') or obj.get('field')
        return [key(x) for x in spec if isinstance(key(x),str)]
    if isinstance(spec,dict):
        for key in ('required','required_fields','fields','required_keys','required_output_fields'):
            if isinstance(spec.get(key),list):
                return contract_keys(spec[key])
            if isinstance(spec.get(key),dict):
                return list(spec[key])
        if isinstance(spec.get('properties'),dict):
            return list(spec['properties'])
        return list(spec)
    return []

def audit(w,a):
    case=load(a.case)
    result=load(a.result)
    spec=case.get('output_contract',{})
    need=contract_keys(spec)
    errors=[]
    if 'case_id' not in result or result['case_id']!=case.get('case_id'):
        errors.append('case_id missing or changed')
    missing=[k for k in need if k not in result]
    if missing:
        errors.append('missing inferred fields: '+str(missing))
    empty=[k for k in need if k in result and result[k] in (None,'',[],{})]
    book=load(w/'catalog.json')
    root=Path(load(w/'root.json'))
    hashes=0
    for f in book['files']:
        if f['status'] in ('indexed','unreadable'):
            try:
                getfile(root,book,f['path'])
                hashes+=1
            except Exception as exc:
                errors.append(str(exc))
    claims=0
    if a.ledger:
        verified=verify(w,load(a.ledger))
        errors.extend(verified['errors'])
        claims=len(verified['claims'])
        save(w/'checked.json',verified)
    report=dict(ok=not errors,inferred_fields=need,empty_review=empty,errors=errors,
                hashes_checked=hashes,claims_checked=claims,summary=book['summary'],
                scope='limited schema heuristic; manually compare exact contract, answer alignment, artifacts and status')
    save(w/'audit.json',report)
    emit(report)
    return int(not report['ok'])

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('-w','--work',type=Path,default=Path('/app/work/kb'))
    sub=cli.add_subparsers(required=True)
    def command(label,fn,helptext):
        cmd=sub.add_parser(label,help=helptext)
        cmd.set_defaults(fn=fn)
        return cmd
    c=command('scan',scan,'snapshot allowed files into a fresh work directory')
    c.add_argument('root',type=Path)
    c.add_argument('--policy',type=Path)
    c=command('search',search,'retrieve candidates; append reproducible search log')
    c.add_argument('query',nargs='?')
    c.add_argument('--batch',type=Path)
    c.add_argument('--path',action='append')
    c.add_argument('--role',action='append')
    c.add_argument('--version')
    c.add_argument('-k',type=int,default=8)
    c.add_argument('--width',type=int,default=230)
    c.add_argument('--quiet',action='store_true')
    c=command('show',show,'inspect exact text by id or --path')
    c.add_argument('ids',nargs='*')
    c.add_argument('--path',action='append')
    c.add_argument('--around',type=int,default=0)
    c.add_argument('--offset',type=int,default=0)
    c.add_argument('--limit',type=int,default=16)
    c=command('diff',compare,'compare two indexed texts by their exact source paths')
    c.add_argument('left')
    c.add_argument('right')
    c.add_argument('--limit',type=int,default=70)
    c=command('recover',recover,'make non-overwriting, hash-verified local copies from an authorized plan')
    c.add_argument('plan',type=Path)
    c.add_argument('out',type=Path)
    c=command('check',check,'reopen cited originals and verify a claim ledger')
    c.add_argument('ledger',type=Path)
    c=command('audit',audit,'recheck hashes and infer required result keys; optional ledger')
    c.add_argument('case',type=Path)
    c.add_argument('result',type=Path)
    c.add_argument('--ledger',type=Path)
    a=cli.parse_args()
    if getattr(a,'k',1)<1:
        cli.error('k must be positive')
    try:
        return a.fn(a.work.resolve(),a) or 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f'{type(exc).__name__}: {exc}',file=sys.stderr)
        return 2

if __name__=='__main__':
    sys.exit(main())
