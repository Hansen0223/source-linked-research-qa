"""Offline synthetic exercise and regression checks. No official case or gold data."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
def put(p,data):
    p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text(data if isinstance(data,str) else json.dumps(data,ensure_ascii=False),encoding='utf-8')
    return p

def read(p):
    return json.loads(p.read_text(encoding='utf-8'))

def run(base):
    w=base/'work'
    root=base/'library'
    target=base/'restored'
    def call(*args,code=0,workspace=w):
        r=subprocess.run([sys.executable,'-B',str(HERE/'kb.py'),'-w',str(workspace),*map(str,args)],
                         capture_output=True,encoding='utf-8',env={**__import__('os').environ,'PYTHONUTF8':'1'})
        if r.returncode!=code:
            raise AssertionError((args,r.returncode,r.stdout,r.stderr))
        return json.loads(r.stdout) if r.stdout else None
    def require(ok,desc):
        if not ok:
            raise AssertionError(desc)
        checks.append(desc)
    checks=[]
    old='records/series_v1.md'
    new='records/series_v2.md'
    alias='copies/scan-A.txt'
    put(root/old,'# 天文观测\n\nOrion: sample size = 12 fields.\n')
    updated='# 天文观测\n\nOrion: sample size = 18 fields.\n\nExclusions: cloudy sky.\n'
    put(root/new,updated)
    put(root/alias,updated)
    put(root/'access.csv','record,status\nseries_v2,current\n')
    put(root/'notes.json',{'station':'West','code':'AX900'})
    put(root/'private'/'future.txt','NEVER_EXPORT_X43')
    put(root/'empty.txt','')
    put(root/'embargo'/'deferred.txt','UNAVAILABLE_TEST')
    put(root/'junk.bin','\x00\x01')
    def fingerprints():
        return {p.relative_to(root).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
                for p in root.rglob('*') if p.is_file() and 'private' not in p.parts}
    before=fingerprints()
    for n,unsafe in enumerate([{'deny':['private\\future.txt']},{'rules':{'private':'deny'}}]):
        call('scan',root,'--policy',put(base/'invalid.json',unsafe),code=2,workspace=base/f'bad-scope-{n}')
        require(not (base/f'bad-scope-{n}'/'index.json').exists(),'invalid policy rejected before indexing '+str(n))
    cfg=put(base/'scope.json',{'deny':['private'],'files':{
        old:{'version':'v1','family':'series'},new:{'version':'v2','family':'series','canonical':True,'note':'access.csv row 2'},
        'access.csv':{'role':'admin'},'embargo':{'access':'inventory'},'lost.txt':{'access':'inventory'}}})
    summary=call('scan',root,'--policy',cfg)
    book=read(w/'catalog.json')
    idx=read(w/'index.json')
    require('NEVER_EXPORT' not in str(idx)+str(book) and 'future.txt' not in str(book),'denied directory not traversed')
    require(summary['counts']['unreadable']==2 and summary['counts']['denied']==1,'gaps classified')
    require('UNAVAILABLE_TEST' not in str(idx) and 'deferred.txt' not in str(book),'inventory only directory not read')
    require(book['issues'][0][0]=='lost.txt','missing inventory entry')
    require(book['duplicates'][0]['representative']==new and summary['duplicate_sets']==1,'verified alias group')
    require(summary['version_sets']==1,'versions preserved')
    require(all(f['sha256']==before[f['path']] for f in book['files'] if 'sha256' in f),'independent hash agreement')
    meta=call('search','AX900')
    require(meta['hits'][0]['path']=='notes.json','identifier search')
    require(call('search','"unknown climate code"')['count']==0,'literal no hit')
    q=call('search','样本量','--role','document')
    hits=q['hits']
    require({r['path'] for r in hits}=={old,new},'cross-language retrieval returns both snapshots once')
    require(call('search','样本量','--version','v2')['count']==1,'version filter')
    require(call('search','样本量','--path',alias)['hits'][0]['path']==alias,'alias-specific path lookup')
    require(call('search','current','--role','admin')['hits'][0]['loc'].startswith('row 2'),'administrative evidence locator')
    require(call('diff',old,new)['total']>0,'text delta')
    ids={h['path']:h['id'] for h in hits}
    require(call('show',ids[new],'--around','1')['total']==3,'context spans')
    cited=[{'id':ids[new],'quote':'18 fields','version':'v2'},{'id':ids[old],'quote':'12 fields','version':'v1'}]
    ledger=put(base/'claims.json',[{'id':'a','claim':'Field count differs across records.','status':'conflict',
                                'gap':'The records give different counts. Check collection protocols.', 'refs':cited},
                               {'id':'b','claim':'Telescope not established in reviewed passages.','status':'missing',
                                'gap':'Need the equipment log.'}])
    require(call('check',ledger)['ok'],'literal quote replay')
    via_alias=read(ledger)
    via_alias[0]['refs'][0]={'id':ids[new],'quote':'18 fields','path':alias}
    require(call('check',put(base/'alias.json',via_alias))['ok'],'alias with different extension, same parsing coordinates')
    original=read(ledger)
    for key,val in [('quote','180 fields'),('version','v1'),('loc','p900'),('path',old)]:
        bad=read(ledger)
        bad[0]['refs'][0][key]=val
        require(not call('check',put(base/'bad.json',bad),code=1)['ok'],'reject wrong '+key)
    plan=put(base/'recover.json',[dict(src=new,dst='verified/current.md',reason='synthetic copy request',sha256=before[new])])
    require(call('recover',plan,target)[0]['status']=='copied_verified','verified copy')
    require(call('recover',plan,target)[0]['status']=='verified_existing','idempotent replay')
    require(call('scan',target,'--policy',w/'restored-policy.json',workspace=base/'recovered-index')['unique_hashed']==1,'reindex recovered tree')
    restored=read(base/'recovered-index'/'catalog.json')['files'][0]
    require(restored['version']=='v2' and restored['source']==new and restored['family']=='series','retain declared version and provenance across rename')
    plan2=put(base/'bad-plan.json',[dict(src=old,dst='verified/current.md',reason='collision test'),
                                    dict(src=new,dst='../bad.md',reason='invalid destination'),
                                    dict(src='private/future.txt',dst='not-allowed.txt',reason='outside scope')])
    statuses=[x['status'] for x in call('recover',plan2,target,code=1)]
    require(statuses==['conflict','failed','failed'] and not (base/'bad.md').exists() and
            (target/'verified/current.md').read_bytes()==(root/new).read_bytes(),'no overwrite, outside path or denied read')
    spec=put(base/'case.json',dict(case_id='demo',output_contract={'required':['answers','status']}))
    result=put(base/'result.json',dict(case_id='demo',answers=original,status='partial'))
    require(call('audit',spec,result,'--ledger',ledger)['ok'],'case contract and source check')
    require(not call('audit',spec,put(base/'bad-result.json',dict(case_id='changed')),code=1)['ok'],'contract mismatch')
    require(fingerprints()==before,'input hashes unchanged')
    put(root/new,updated+'Synthetic change to disposable fixture.\n')
    require(not call('check',ledger,code=1)['ok'],'reject stale source after simulated drift')
    require(call('scan',put(base/'empty'/'x','').parent,workspace=base/'empty-index')['chunks']==0,'no extractable content')
    blanks=base/'blank'
    blanks.mkdir()
    require(call('scan',blanks,workspace=base/'blank-index')['counts']=={},'empty directory')
    # Controlled lexical comparison: same authorized representative passages and same query.
    literal=[r['id'] for r in idx if r['role']=='document' and '样本量' in r['text']]
    gold={r['id'] for r in idx if r['path'] in (old,new) and 'fields.' in r['text']}
    require(len(gold)==2 and not literal and {h['id'] for h in hits}==gold,'paired literal versus expanded retrieval')
    print(json.dumps({'synthetic_only':True,'passed':len(checks),'checks':checks,
        'sample_query':'样本量','literal_hits':len(literal),'retrieved_gold':len(gold),'gold':len(gold)},
        ensure_ascii=False,indent=2))

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('scratch',type=Path,help='writable directory for disposable synthetic inputs')
    opt=parser.parse_args()
    opt.scratch.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=opt.scratch.resolve()) as tmp:
        run(Path(tmp))
