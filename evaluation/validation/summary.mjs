import {readFileSync} from 'node:fs';
const rows=readFileSync(new URL('trials.csv',import.meta.url),'utf8').trim().split('\n').slice(1).map(x=>x.split(','));
function median(xs) {
    xs.sort((a,b)=>a-b);
    const k=Math.floor(xs.length/2);
    return (xs[k]+xs[xs.length-1-k])/2;
}
for (const clients of [1,4,12]){
    const sample=build=>rows.filter(r=>r[1]===build && Number(r[2])===clients);
    const metric=(build,index)=>median(sample(build).map(r=>Number(r[index])));
    const metrics=[4,5,6,7].map(index=>{
        const a=metric('base',index), b=metric('candidate',index);
        return [a,b,100*(b/a-1)].map(x=>x.toFixed(3));
    });
    console.log({clients,metrics});
}
