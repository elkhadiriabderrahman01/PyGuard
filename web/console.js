'use strict';
const $ = id => document.getElementById(id);
const text = (id,value) => $(id).textContent=value;
const date = s => new Date(s).toLocaleString();
const node = (tag,value,cls='') => {
  const n=document.createElement(tag); n.className=cls; n.textContent=value; return n;
};
function button(label,fn){
  const n=node('button',label); n.type='button';
  n.onclick=()=>Promise.resolve().then(fn).catch(e=>text('notice',e.message)); return n;
}
const tag = t => node('span',t,'tag '+({ALLOW:'good',BLOCK:'bad',HIGH:'bad',CRITICAL:'bad',LOW:'good'}[t]||'gold'));
let data, view=0, page=0, busy=false;
const headings=['Network activity','Incident investigation','Firewall rules'];
const notes=['Latest 250 events in the table. Totals include all records.',
  'Review history and assign an investigator.',
  'First match wins. Default BLOCK. Saved changes apply on the next startup.'];
async function api(path,payload){
  const res=await fetch('/api/'+path,payload ? {
    method:'POST', headers:{'Content-Type':'application/json','X-PyGuard':'edit'},
    body:JSON.stringify(payload)
  }:{});
  if(!res.ok){
    const msg=await res.json().catch(()=>({}));
    throw Error(typeof msg.detail==='string'?msg.detail:'Request failed. Check inputs ('+res.status+').');
  }
  return res.json();
}
async function refresh(){
  if(busy)return;
  busy=true;
  try{
    data=await api('state');
    draw();
    text('sync','Updated '+new Date().toLocaleTimeString());
    $('sync').className='good';
  }catch(e){text('sync','Offline / stale data');$('sync').className='bad';text('notice',e.message);}
  finally{busy=false;}
}
function chart(){
  const end=new Date(); end.setUTCMinutes(0,0,0);
  const hours=Array.from({length:24},(_,i)=>{
    const d=new Date(+end-(23-i)*3600000);
    const h=data.hours.find(r=>Date.parse(r.hour)===+d);
    return {label:d.toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'}),total:h?.total||0,blocked:h?.blocked||0};
  });
  const top=Math.max(...hours.map(h=>h.total));
  $('bars').replaceChildren(...hours.map(h=>{
    const bar=node('div','','bar');
    bar.style.height=(100*h.total/(top||1))+'%';
    const red=node('em',''),green=node('i','');
    red.style.height=(100*h.blocked/(h.total||1))+'%';
    green.style.flex='1'; bar.append(red,green);
    bar.title=h.label+' / '+(h.total-h.blocked)+' allowed / '+h.blocked+' blocked';
    return bar;
  }));
  $('axis').replaceChildren(...[0,6,12,18,23].map(i=>node('span',hours[i].label)));
  text('peak',(top?'Peak '+top+' events/hour':'No events in the last 24 hours')+
    '  |  Last event '+(data.events.length?date(data.events[0].timestamp):'none')+'  |  '+data.stats.alerts+' alerts overall');
}
function draw(){
  if(!data)return;
  const {stats,events,cases,rules}=data;
  text('total',stats.total);text('allowed',stats.total-stats.blocked);text('blocked',stats.blocked);
  text('active',cases.filter(c=>['OPEN','INVESTIGATING'].includes(c.status)).length);
  if(!view)chart();
  const cols=[['Time','Source','Destination','Protocol','Decision','Reason','Alert'],
    ['ID','Source','Type','Severity','Status','Analyst',''],
    ['Order','Action','Protocol','Source','Destination','State','Controls']][view];
  const header=node('tr','');header.append(...cols.map(v=>node('th',v)));
  document.querySelector('thead').replaceChildren(header);
  const query=$('search').value.toLowerCase();
  const rows=[events,cases,rules][view].map((r,i)=>({r,i})).filter(({r})=>
    Object.values(r).join(' ').toLowerCase().includes(query)&&
    (view||!$('filter').value||r.action===$('filter').value));
  const body=document.querySelector('tbody');body.replaceChildren();
  page=Math.min(page,Math.max(0,Math.ceil(rows.length/10)-1));
  const endpoint=(ip,port)=>(ip||'ANY')+(port?':'+port:'');
  for(const {r,i} of rows.slice(page*10,page*10+10)){
    const tr=node('tr','');
    let fields;
    if(view===0) fields=[date(r.timestamp),node('code',r.source_ip),node('code',endpoint(r.destination_ip,r.destination_port)),r.protocol,tag(r.action),r.reason,r.threat_type||'-'];
    if(view===1) fields=['#'+r.id,r.source_ip,r.incident_type,tag(r.severity),r.status,r.assigned_to||'Unassigned',button('Review',()=>review(r.id))];
    if(view===2){
      const controls=node('div','','tools');
      controls.append(button('Edit',()=>rule(i)));
      if(i)controls.append(button('Up',()=>move(i,-1)));
      if(i<rules.length-1)controls.append(button('Down',()=>move(i,1)));
      controls.append(button('Remove',()=>move(i,0)));
      fields=[i+1,tag(r.action),r.protocol||'ANY',endpoint(r.source_ip,r.source_port),endpoint(r.destination_ip,r.destination_port),r.connection_state||'ANY',controls];
    }
    for(const item of fields){const td=node('td','');td.append(item);tr.append(td);}
    body.append(tr);
  }
  if(!rows.length){const tr=node('tr',''),td=node('td','No matching records','empty');td.colSpan=cols.length;tr.append(td);body.append(tr);}
  text('count',rows.length+' records / Page '+(page+1)+' of '+Math.max(1,Math.ceil(rows.length/10)));
  $('prev').disabled=!page;$('next').disabled=(page+1)*10>=rows.length;
}
function editor(title,detail,fields,save){
  text('caption',title);text('detail',detail);text('error','');
  const form=$('editor'),box=node('div','','fields');form.replaceChildren(box);
  for(const [key,label,value,choices] of fields){
    const l=node('label',label),input=node(choices?'select':'input','');
    input.name=key;
    if(choices)for(const option of choices)input.add(new Option(option,option));
    if(key.endsWith('port')){input.type='number';input.min=1;input.max=65535;}
    input.value=value??'';l.append(input);box.append(l);
  }
  const submit=node('button','Save changes','primary');form.append(submit);
  form.onsubmit=async e=>{
    e.preventDefault();submit.disabled=true;
    try{await save(Object.fromEntries(new FormData(form)));$('modal').close();await refresh();}
    catch(err){text('error',err.message);}
    finally{submit.disabled=false;}
  };
  $('modal').showModal();
}
async function review(id){
  const r=await api('incidents/'+id);
  editor('Incident #'+id+' / '+r.source_ip,r.description+'\n'+r.event_count+' events\n\nHistory\n'+
    r.history.map(h=>date(h.changed_at)+'  '+h.action+'  '+(h.new_value||'')).join('\n'),[
    ['status','Status',r.status,['OPEN','INVESTIGATING','RESOLVED','CLOSED']],
    ['severity','Severity',r.severity,['LOW','MEDIUM','HIGH','CRITICAL']],
    ['assigned_to','Analyst',r.assigned_to]
  ],async values=>{
    await api('incidents/'+id,{...values,version:r.updated_at});text('notice','Incident updated.');
  });
}
async function policy(previous,rules){
  const result=await api('rules',{previous,rules});
  text('notice','Saved for next startup. Backup: '+result.backup);
}
async function move(i,delta){
  const previous=data.rules,rules=previous.slice();
  if(!confirm((delta?'Move':'Remove')+' rule #'+(i+1)+' and save the policy?'))return;
  const [item]=rules.splice(i,1);if(delta)rules.splice(i+delta,0,item);
  await policy(previous,rules);await refresh();
}
function rule(i){
  const previous=data.rules,r=previous[i]||{};
  editor(previous[i]?'Edit rule #'+(i+1):'Add rule','Use ANY for all addresses. Leave ports blank for all ports.',[
    ['action','Action',r.action||'BLOCK',['BLOCK','ALLOW']],
    ['protocol','Protocol',r.protocol||'ANY',['ANY','TCP','UDP','ICMP']],
    ['source_ip','Source IP / CIDR',r.source_ip||'ANY'],
    ['destination_ip','Destination IP / CIDR',r.destination_ip||'ANY'],
    ['source_port','Source port',r.source_port],['destination_port','Destination port',r.destination_port],
    ['connection_state','Connection state',r.connection_state||'ANY',['ANY','NEW','ESTABLISHED']]
  ],async values=>{
    for(const k of ['source_port','destination_port'])values[k]=values[k]?Number(values[k]):null;
    const rules=previous.slice();rules[i]=values;await policy(previous,rules);
  });
}
document.querySelectorAll('nav button').forEach((b,i)=>b.onclick=()=>{
  view=i;page=0;document.querySelector('nav .active').className='';b.className='active';
  text('title',headings[i]);text('subtitle',notes[i]);text('heading',['Recent events','Incident register','Ordered policy'][i]);
  $('overview').hidden=i!==0;$('filter').hidden=i!==0;$('add').hidden=i!==2;
  $('search').placeholder=['Search events','Search incidents','Search rules'][i];
  $('search').value='';text('notice','');draw();
});
$('search').oninput=$('filter').onchange=()=>{page=0;draw();};
$('prev').onclick=()=>{page--;draw();};$('next').onclick=()=>{page++;draw();};
$('refresh').onclick=refresh;$('close').onclick=()=>$('modal').close();
$('add').onclick=()=>{if(data)rule(data.rules.length);};
refresh();setInterval(refresh,5000);
