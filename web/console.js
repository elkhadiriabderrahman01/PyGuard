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
const headings=['Network overview','Incident investigation','Firewall rules'];
const notes=['Local event database | Refreshes every 5 seconds',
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
    if(!h.total)bar.style.visibility='hidden';
    bar.style.height=(100*h.total/(top||1))+'%';
    const red=node('em',''),green=node('i','');
    red.style.height=(100*h.blocked/(h.total||1))+'%';
    green.style.flex='1'; bar.append(red,green);
    bar.title=h.label+' / '+(h.total-h.blocked)+' allowed / '+h.blocked+' blocked';
    return bar;
  }));
  $('axis').replaceChildren(...[0,6,12,18,23].map(i=>node('span',hours[i].label)));
  if(!top){
    const empty=node('span','No events recorded in the last 24 hours','sub');
    empty.style.cssText='margin:auto;background:var(--card);padding:8px 16px';
    $('bars').replaceChildren(empty);
  }
  text('peak',(top?'Peak '+top+' events/hour':'24-hour total 0')+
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
    (view||!Number($('window').value)||Date.parse(r.timestamp)>=Date.now()-Number($('window').value)*3600000)&&
    Object.values(r).join(' ').toLowerCase().includes(query)&&
    (view||!$('filter').value||r.action===$('filter').value));
  if(!view)breakdown(rows.map(item=>item.r));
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
  text('count',rows.length+(rows.length===1?' record':' records')+' / Page '+(page+1)+' of '+Math.max(1,Math.ceil(rows.length/10)));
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
const root=document.documentElement;
const panels=$('panels'), tray=$('layout');
const cards=Object.fromEntries([...panels.children].map(el=>[el.dataset.key,el]));
const names={summary:'Summary',traffic:'Traffic',breakdown:'Breakdown',events:'Recent events'};
const defaults=()=>({order:Object.keys(names),sizes:{summary:12,traffic:8,breakdown:4,events:12},hidden:[]});
let layout=defaults(),editing=false,drag=null;
function remember(k,v){try{localStorage.setItem('pyguard.'+k,v);}catch{ text('notice','Preferences available for this session only.'); }}
function read(k){try{return localStorage.getItem('pyguard.'+k);}catch{return null;}}
try{
  const saved=JSON.parse(read('layout'));
  if(saved && saved.order.slice().sort().join()===Object.keys(names).sort().join() &&
    Array.isArray(saved.hidden) && saved.order.every(k=>[4,6,8,12].includes(saved.sizes[k])))layout=saved;
}catch{}
function theme(isLight){
  root.classList.toggle('light',isLight);
  text('theme',isLight?'Dark mode':'Light mode');
}
theme(read('theme')==='light');
$('theme').onclick=()=>{
  theme(!root.classList.contains('light'));
  remember('theme',root.classList.contains('light')?'light':'dark');
};
function shift(k,to){
  const list=layout.order;
  list.splice(list.indexOf(k),1);list.splice(to,0,k);
  arrange();
}
function arrange(){
  tray.hidden=!editing;
  $('custom').hidden=!!view;
  text('custom',editing?'Done':'Customize');
  tray.replaceChildren(node('strong','Show panels'));
  for(const key of layout.order){
    const el=cards[key];
    const index=layout.order.indexOf(key);
    const hidden=layout.hidden.includes(key);
    el.hidden=view?key!=='events':hidden;
    el.style.setProperty('--size',view?12:layout.sizes[key]);
    if(panels.children[index]!==el)panels.insertBefore(el,panels.children[index]);
    el.querySelector('.editbar')?.remove();
    if(!editing)continue;
    const label=node('label',''), check=node('input','');
    check.type='checkbox';check.checked=!hidden;
    check.onchange=()=>{
      layout.hidden=hidden?layout.hidden.filter(x=>x!==key):[...layout.hidden,key];
      arrange();
    };
    label.append(check,names[key]);tray.append(label);
    const bar=node('div','','editbar'),grip=node('span','::  '+names[key],'grip');
    grip.draggable=true;
    grip.ondragstart=e=>{drag=key;e.dataTransfer.setData('text/plain',key);};
    grip.ondragend=()=>{drag=null;for(const card of Object.values(cards))card.classList.remove('over');};
    const width=node('select','');
    width.setAttribute('aria-label',names[key]+' width');
    for(const [n,t] of [[4,'1/3 width'],[6,'Half width'],[8,'2/3 width'],[12,'Full width']])width.add(new Option(t,n));
    width.value=layout.sizes[key];
    width.onchange=()=>{layout.sizes[key]=Number(width.value);arrange();};
    const up=button('Earlier',()=>shift(key,index-1)),down=button('Later',()=>shift(key,index+1));
    up.disabled=!index;down.disabled=index===layout.order.length-1;
    bar.append(grip,width,up,down,button('Hide',()=>check.click()));
    el.prepend(bar);
  }
  tray.append(button('Restore defaults',()=>{layout=defaults();arrange();}));
  remember('layout',JSON.stringify(layout));
}
for(const [key,card] of Object.entries(cards)){
  card.ondragover=e=>{if(editing&&drag){e.preventDefault();card.classList.add('over');}};
  card.ondragleave=()=>card.classList.remove('over');
  card.ondrop=e=>{
    if(!editing||!drag)return;
    e.preventDefault();
    for(const panel of Object.values(cards))panel.classList.remove('over');
    const from=drag;drag=null;shift(from,layout.order.indexOf(key));
  };
}
$('custom').onclick=()=>{editing=!editing;arrange();};
function breakdown(rows){
  const field=$('group').value;
  const counts=new Map();
  for(const row of rows){
    if(field==='source_ip'&&row.action!=='BLOCK')continue;
    const value=row[field]??'No port';
    counts.set(value,(counts.get(value)||0)+1);
  }
  const ranked=[...counts].sort((a,b)=>b[1]-a[1]).slice(0,5);
  const target=$('rank');
  target.replaceChildren();
  if(!ranked.length)target.append(node('p','No matching events.','empty'));
  for(const [name,count] of ranked){
    const item=node('div',''),line=node('div','','row'),track=node('div','','track'),fill=node('div','');
    line.append(node('code',name),node('strong',count));
    fill.style.width=(100*count/ranked[0][1])+'%';
    track.append(fill);item.append(line,track);target.append(item);
  }
  text('sample','Top 5 by count | '+rows.length+(rows.length===1?' matching event':' matching events')+' from the latest '+data.events.length);
}
$('group').onchange=draw;
arrange();
document.querySelectorAll('nav button').forEach((b,i)=>b.onclick=()=>{
  view=i;page=0;document.querySelector('nav .active').className='';b.className='active';
  text('title',headings[i]);text('subtitle',notes[i]);text('heading',['Recent events','Incident register','Ordered policy'][i]);
  editing=false;arrange();$('window').hidden=$('scope').hidden=i!==0;$('filter').hidden=i!==0;$('add').hidden=i!==2;
  $('filter').value='';$('window').value='0';$('search').placeholder=['Search events','Search incidents','Search rules'][i];
  $('search').value='';text('notice','');draw();
});
$('window').onchange=$('search').oninput=$('filter').onchange=()=>{page=0;draw();};
$('prev').onclick=()=>{page--;draw();};$('next').onclick=()=>{page++;draw();};
$('refresh').onclick=refresh;$('close').onclick=()=>$('modal').close();
$('add').onclick=()=>{if(data)rule(data.rules.length);};
refresh();setInterval(refresh,5000);
