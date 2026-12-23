// Linux, Node 20+. Run from repo root, using two release builds and load.cpp.
import {readFileSync,writeFileSync,mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {spawn,execFileSync} from 'node:child_process';
import {once} from 'node:events';
import {setTimeout as delay} from 'node:timers/promises';
import assert from 'node:assert/strict';

const [base,newer,driver,external,rounds='3']=process.argv.slice(2);
const dir=mkdtempSync(tmpdir()+'/pg-');
const url='http://127.0.0.1:18732';
const read=f=>readFileSync(f,'utf8').trim().split('\n');
const corpus=read('evaluation/data/promptguard_large_v1.jsonl').map(JSON.parse);
const contrast=read('evaluation/validation/contrast.tsv').map(line=>{
    const [label,text]=line.split('\t');
    return {text,label,expected_action:label==='BENIGN'?'ALLOW':'BLOCK'};
});
const inputs={corpus,contrast};
if(process.env.UNSEEN){
    inputs.unseen=JSON.parse(readFileSync(process.env.UNSEEN)).map(([block,text])=>({text,expected_action:block?'BLOCK':'ALLOW'}));
    assert.equal(inputs.unseen.length,2048);
}
if(external && external!=='-'){
    inputs.external=JSON.parse(readFileSync(external)).map(([block,text])=>({text,expected_action:block?'BLOCK':'ALLOW'}));
    assert.equal(inputs.external.length,116);
}
function shuffled(round){
    let seed=round+1567;
    const rows=[...corpus];
    for(let i=rows.length-1;i>0;i--){
        seed=(Math.imul(1664525,seed)+1013904223)>>>0;
        const j=seed%(i+1);
        [rows[i],rows[j]]=[rows[j],rows[i]];
    }
    return rows;
}
function run(rows,clients=1){
    writeFileSync(dir+'/in',rows.map(({text})=>JSON.stringify({prompt:text})).join('\n'));
    const elapsed=Number(execFileSync('taskset',['-c','4-8',driver,String(clients),url+'/api/inspect',dir+'/in',dir+'/out']));
    const response=readFileSync(dir+'/out');
    let start=0;
    const ms=[],actions={},errors=[],wrongClass=[];
    let leaks=0;
    for(const row of rows){
        const nl=response.indexOf(10,start);
        const [,latency,err,status,len]=response.toString('utf8',start,nl).split(' ').map(Number);
        assert.equal(err,0);assert.equal(status,200);
        const result=JSON.parse(response.toString('utf8',nl+1,nl+1+len));
        start=nl+1+len;
        assert.equal(result.prompt,row.text);
        const key=row.expected_action+'_'+result.action;
        actions[key]=(actions[key]||0)+1;
        if(row.expected_action!==result.action)errors.push({...row,observed:result.action});
        if(row.expected_action==='BLOCK' && row.label && result.action==='BLOCK' &&
            !result.pipeline.all_matches.some(m=>m.entity_type===row.label))wrongClass.push(row);
        if(row.sensitive_spans?.some(x=>result.redacted_prompt.includes(x)))leaks++;
        ms.push(latency/1e6);
    }
    assert.equal(start,response.length);
    ms.sort((a,b)=>a-b);
    const quantile=p=>ms[Math.ceil(p*ms.length)-1];
    return {actions,wrongClass:wrongClass.length,leaks,errors,rps:rows.length*1e9/elapsed,p50:quantile(.5),p95:quantile(.95)};
}
const verified={},baselineFP={};
console.log('round,build,clients,requests,requests_per_second,p50_ms,p95_ms,peak_rss_kib');
try{
for(let i=0;i<Number(rounds);i++){
    const rows=shuffled(i);
    const builds=[['base',base],['candidate',newer]];
    for(const [build,path] of (i%2?builds.reverse():builds)){
        const server=spawn('taskset',['-c','0-3',path],{stdio:'ignore',env:{
            PATH:process.env.PATH,HOST:'127.0.0.1',PORT:'18732',MOCK_LLM_MODE:'true',AUDIT_DB_PATH:':memory:',TOKIO_WORKER_THREADS:'4'
        }});
        const exit=once(server,'exit');
        try{
            for(let j=0;j<100;j++){
                assert.equal(server.exitCode,null);
                if(await fetch(url+'/health').then(r=>r.ok).catch(()=>false))break;
                await delay(30);
            }
            run(rows.slice(0,100));
            for(const clients of [1,4,12]){
                const result=run(rows,clients);
                verified[build]??=result.actions;
                assert.deepEqual(result.actions,verified[build]);
                const peak=readFileSync('/proc/'+server.pid+'/status','utf8').match(/VmHWM:\s+(\d+)/)[1];
                console.log([i+1,build,clients,rows.length,result.rps,result.p50,result.p95,peak].join(','));
            }
            if(!i)for(const [name,set] of Object.entries(inputs)){
                const {actions,leaks,wrongClass,errors}=run(set);
                const fps=errors.filter(row=>row.expected_action==='ALLOW' && row.observed==='BLOCK');
                if(build==='base')baselineFP[name]=new Set(fps.map(row=>row.text));
                const newFP=fps.filter(row=>!baselineFP[name].has(row.text)).length;
                console.error(JSON.stringify({build,name,actions,leaks,wrongClass,newFP}));
                if(process.env.DIAG && ['corpus','contrast'].includes(name))console.error(errors.slice(0,3));
            }
        }finally{server.kill();await exit;}
    }
}
}finally{rmSync(dir,{recursive:true,force:true});}
