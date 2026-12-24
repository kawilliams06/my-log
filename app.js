'use strict';
{
const $=i=>document.getElementById(i), esc=s=>String(s??'').replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';');
const DAY=864e5, enc=new TextEncoder(), dec=new TextDecoder();
const uid=()=>[...crypto.getRandomValues(new Uint8Array(12))].map(b=>b.toString(16).padStart(2,'0')).join('');
const p2=n=>String(n).padStart(2,'0');
const dk=t=>{const d=new Date(t);return d.getFullYear()+'-'+p2(d.getMonth()+1)+'-'+p2(d.getDate())};
const local=t=>dk(t)+'T'+p2(new Date(t).getHours())+':'+p2(new Date(t).getMinutes());
const addD=(t,n)=>{const d=new Date(t);d.setDate(d.getDate()+n);return +d};
const fmt=(t,o)=>new Date(t).toLocaleString([],o||{month:'short',day:'numeric',hour:'numeric',minute:'2-digit'});
const say=m=>{const e=$('toast');e.textContent=m;e.hidden=false;clearTimeout(say.t);say.t=setTimeout(()=>e.hidden=true,3800)};

/* ---- storage: every record and file is AES-GCM encrypted before it is written ---- */
let demo=false,key=null,idb=null,R=new Map(),mem=new Map(),tab='home',filter='',outcome='attack',span=90,drafts={},sub={physical:'log',mental:'journal',more:'apps',patterns:'week'},vt='',span_='week',anchor=Date.now();
const ITER=600000;
const rq=r=>new Promise((y,n)=>{r.onsuccess=()=>y(r.result);r.onerror=()=>n(r.error)});
const openDB=async()=>{if(idb)return;const r=indexedDB.open('bodymind',1);r.onupgradeneeded=()=>['meta','recs','blobs'].forEach(s=>r.result.createObjectStore(s));idb=await rq(r)};
const st=(s,m)=>idb.transaction(s,m||'readonly').objectStore(s);
const write=(s,id,v)=>new Promise((y,n)=>{const t=idb.transaction(s,'readwrite');v===undefined?t.objectStore(s).delete(id):t.objectStore(s).put(v,id);t.oncomplete=()=>y();t.onerror=t.onabort=()=>n(t.error)});
const derive=async(pass,salt)=>crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:ITER},await crypto.subtle.importKey('raw',enc.encode(pass.normalize('NFKC')),'PBKDF2',false,['deriveKey']),{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
const seal=async(k,id,buf)=>{const iv=crypto.getRandomValues(new Uint8Array(12)),c=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(id)},k,buf)),o=new Uint8Array(12+c.length);o.set(iv);o.set(c,12);return o};
const unseal=(k,id,u)=>crypto.subtle.decrypt({name:'AES-GCM',iv:u.slice(0,12),additionalData:enc.encode(id)},k,u.slice(12));
const put=async r=>{if(!demo)await write('recs',r.id,await seal(key,r.id,enc.encode(JSON.stringify(r))));R.set(r.id,r);hot()};
const del=async id=>{const r=R.get(id);if(!demo)await write('recs',id);R.delete(id);if(r?.blob){if(!demo)await write('blobs',r.blob);mem.delete(r.blob)}hot()};
const putBlob=async(id,buf)=>{demo?mem.set(id,buf):await write('blobs',id,await seal(key,id,buf))};
const getBlob=async id=>{if(demo)return mem.get(id);const b=await rq(st('blobs').get(id));return b&&unseal(key,id,b)};
const hot=()=>{if(demo)window.claude?.hot?.snapshot?.(()=>({recs:[...R.values()].filter(r=>!r.blob),tab,drafts}))};
const cfg=()=>R.get('cfg')||{id:'cfg',type:'cfg',goal:64};

/* ---- what can be recorded ---- */
const sev=['sev','Severity, 0 to 10','range'],note=['note','Notes','area'];
const F={
attack:{n:'Attack',a:'p',f:[['what','What happened','text'],sev,['mins','How long, in minutes','number'],['tags','Possible triggers, separated by commas','text'],note]},
symptom:{n:'Symptom',a:'p',f:[['what','Symptom','text'],sev,note]},
dose:{n:'Medication dose',s:'Dose',a:'p',f:[['what','Medication','text'],['status','Status','sel',['Taken','Missed']],note]},
medchange:{n:'Medication change',s:'Med change',a:'p',f:[['what','Medication','text'],['status','Change','sel',['Started','Dose raised','Dose lowered','Stopped']],note]},
water:{n:'Water',a:'p',f:[['val','Ounces','number']]},
food:{n:'Food',a:'p',f:[['what','What you ate','text'],['tags','Tags, separated by commas (dairy, salty, caffeine)','text'],['photo','Photo','photo'],note]},
bowel:{n:'Bowel movement',s:'Bowel',a:'p',f:[['status','Bristol type','sel',['1 Hard lumps','2 Lumpy','3 Cracked','4 Smooth','5 Soft pieces','6 Mushy','7 Liquid']],note]},
flow:{n:'Period',a:'p',f:[['status','Flow today','sel',['Spotting','Light','Medium','Heavy']],note]},
bp:{n:'Blood pressure',s:'Pressure',a:'p',f:[['sys','Top number (systolic)','number'],['dia','Bottom number (diastolic)','number'],note]},
hr:{n:'Heart rate',a:'p',f:[['val','Beats per minute','number'],note]},
glucose:{n:'Finger-prick glucose',s:'Glucose',a:'p',f:[['val','mg/dL','number'],['status','When','sel',['Fasting','Before meal','After meal','Other']],note]},
stress:{n:'Stress journal',s:'Stress',a:'m',f:[['sev','Stress level, 0 to 10','range'],['what','What is going on','area'],['body','What you feel in your body','text'],['help','What helped, or might help','text']]},
visible:{n:'Visible check-in',a:'p',f:[]},
cgm:{n:'Glucose sensor',a:'p',f:[]},
med:{n:'Medication',f:[['what','Name','text'],['val','Dose','text'],['per','Times a day (0 if only as needed)','number'],note]},
care:{n:'Doctor or therapist',f:[['what','Name','text'],['area','Section','area2'],['role','Specialty','text'],['tel','Phone','tel'],['url','Portal web address','url'],['status','Records','sel',['Not requested','Requested','Received']],note]},
appt:{n:'Appointment',f:[['what','Who with','text'],['area','Section','area2'],['role','Type, such as therapy or lab work','text'],['place','Place or video link','text'],['ask','Questions to bring','area'],['note','Notes from the visit','area']]},
file:{n:'File',f:[['what','Name','text'],['area','Section','area2'],['role','Kind, such as lab result or stress journal','text'],['from','Doctor or clinic','text'],note]}};
const LOG=Object.keys(F).filter(k=>F[k].a), timed=k=>F[k].a||k==='appt'||k==='file';
const all=(t,area)=>[...R.values()].filter(r=>r.type===t&&(!area||r.area===area));
const tags=s=>String(s||'').split(',').map(x=>x.trim().toLowerCase()).filter(Boolean);
const visRe=/heart|hrv|variab|rate|score|stabil|sleep|pace|budget|minute/i;
const text=r=>{switch(r.type){
 case'attack':return[r.what||'Attack',`Severity ${r.sev}${r.mins?`, ${r.mins} min`:''}${r.tags?`. ${r.tags}`:''}`];
 case'symptom':return[r.what||'Symptom',`Severity ${r.sev}`];
 case'dose':case'medchange':return[r.what||F[r.type].n,r.status];
 case'water':return['Water',`${r.val} oz`];case'food':return[r.what||'Food',r.tags];
 case'bowel':return['Bowel movement',[/^\d/.test(r.status)?`Type ${r.status}`:r.status,r.size,r.color].filter(Boolean).join(', ')];case'flow':return['Period',r.status];
 case'bp':return['Blood pressure',`${r.sys}/${r.dia}`];case'hr':return['Heart rate',`${r.val} bpm${r.src?' daily average':''}`];case'glucose':return['Finger-prick glucose',`${r.val} mg/dL ${r.from||r.status||''}`];case'cgm':return[`${r.from||'Glucose sensor'}`,`Average ${r.avg}, from ${r.low} to ${r.high} mg/dL`];
 case'visible':return['Visible check-in',Object.entries(r.v).filter(([k,v])=>v&&visRe.test(k)===false).sort((a,b)=>b[1]-a[1]).slice(0,4).map(([k,v])=>`${k} ${v}`).join(', ')||'Open to see the details'];
 case'stress':return[`Stress ${r.sev} of 10`,r.what];
 default:return[r.what||F[r.type].n,[r.role,r.val,r.type==='care'?`Records: ${r.status}`:'',r.from].filter(Boolean).join(', ')]}};
const row=r=>{const[a,b]=text(r);return`<button class="row" data-a="${r.type==='file'?'view':r.type==='visible'?'visday':r.type==='cgm'?'cgmday':r.id.startsWith('bal-')?'balday':'edit'}" data-id="${esc(r.id)}"><span>${esc(a)}<small>${esc(String(b||'').slice(0,140))}</small></span>${timed(r.type)?`<time>${esc(fmt(r.t))}</time>`:''}</button>`};
const list=(rs,none)=>rs.length?rs.map(row).join(''):`<p class="dim">${none}</p>`;
const sec=(h,btn,body,plain)=>`<section><div class="hd"><h2>${h}</h2>${btn||''}</div>${plain?body:`<div class="card">${body}</div>`}</section>`;
const add=(k,area,l)=>`<button class="link" data-a="new" data-k="${k}" data-area="${area||''}">${l||'Add'}</button>`;
const band=(h,p,tall)=>`<header class="band ${tall?'tall':''}"><svg class="scene" viewBox="0 0 400 200" preserveAspectRatio="none" aria-hidden="true"><path d="M0 110C60 60 110 70 170 105S300 60 400 95V200H0z" style="fill:var(--h1)"/><path d="M0 150C80 105 150 125 220 140S340 100 400 135V200H0z" style="fill:var(--h2)"/><path d="M0 182C90 150 190 190 270 172S370 165 400 176V200H0z" style="fill:var(--bg)"/></svg>${tall?'<svg style="position:absolute;right:15%;top:84px" width="74" height="74" aria-hidden="true"><circle cx="37" cy="37" r="37" style="fill:var(--sun)"/></svg>':''}<div class="in"><h1>${h}</h1>${p?`<p>${p}</p>`:''}</div></header><div class="in">`;
const seg=(v,o)=>`<div class="seg" role="group" aria-label="Show">${Object.entries(o).map(([k,l])=>`<button data-a="sub" data-v="${v}" data-k="${k}" aria-pressed="${sub[v]===k}">${l}</button>`).join('')}</div>`;
const APPS=[['visible','Visible','Symptoms and all-day heart rate','1624474919'],['flo','Flo','Period and cycle','1038369065'],['balloon','Balloon','Bowel movements','6471620319'],['onetouch','OneTouch Reveal','Finger-prick glucose','651293599'],['lingo','Lingo','Glucose sensor'],['omron','OMRON connect','Blood pressure','1166317885']];
// Web links that Apple's app-link records say open these apps directly.
const DIRECT={visible:'https://app.makevisible.com/',lingo:'https://hellolingo.com/app/',onetouch:'https://onetouchreveal.onelink.me/vzQU/'};
const direct=k=>!cfg().viaShortcut?.[k]&&DIRECT[k];
const oneTap=k=>!demo&&!!cfg().tap?.[k];
const openA=([k,n],l)=>direct(k)?`<a class="btn" href="${DIRECT[k]}" target="_blank" rel="noopener noreferrer">${l||'Open'}</a>`:oneTap(k)||(!demo&&cfg().viaShortcut?.[k])?`<a class="btn" href="shortcuts://run-shortcut?name=${encodeURIComponent('Open '+n)}">${l||'Open'}</a>`:`<button data-a="tapSetup">${l||'Open'}</button>`;
const visDays=()=>all('visible').sort(byNew);
const visAge=(k='vis')=>{const a=cfg()[k]?.at;if(!a)return k==='sync'?'Not synced yet':'Not brought in yet';const n=Math.round((new Date(dk(Date.now())+'T12:00')-new Date(dk(a)+'T12:00'))/DAY);return(k==='sync'?'Synced ':'Updated ')+(n<1?'today':n===1?'yesterday':n+' days ago')};
const GROUPS=[['How you feel',['attack','visible']],['Food and medication',['food','water','dose','medchange']],['Body',['bowel','flow']],['Vitals',['bp','glucose']]];
const logBtns=ks=>`<div class="grid">${ks.map(k=>k==='visible'?openA(APPS[0],'Symptoms in Visible'):`<button data-a="new" data-k="${k}">${F[k].n}</button>`).join('')}</div>`;
const byNew=(a,b)=>b.t-a.t;

/* ---- views ---- */
const days=n=>{const o=[];const d=new Date();d.setHours(12,0,0,0);for(let i=n-1;i>=0;i--)o.push(dk(addD(d,-i)));return o};
const waves=()=>{const D=days(30),b={},m={};for(const r of R.values()){if(r.type==='attack'||r.type==='symptom')b[dk(r.t)]=Math.max(b[dk(r.t)]||0,+r.sev);if(r.type==='stress')m[dk(r.t)]=Math.max(m[dk(r.t)]||0,+r.sev)}
 const strip=(o,y,c,l)=>`<text x="0" y="${y-70}">${l}</text>`+D.map((d,i)=>{const h=(o[d]||0)*5.6;return`<rect x="${i*11.4+1}" y="${y-Math.max(h,2)}" width="7" height="${Math.max(h,2)}" rx="3.5" style="fill:var(${h?c:'--line'})"/>`}).join('');
 return`<svg viewBox="0 0 340 196" width="100%" role="img" aria-label="Worst symptom and highest stress on each of the last 30 days">${strip(b,82,'--warm','Worst attack or symptom logged here')}${strip(m,176,'--cool','Highest stress each day')}<text x="0" y="194">30 days ago</text><text x="340" y="194" text-anchor="end">Today</text></svg>`};
const upcoming=a=>all('appt',a).filter(r=>r.t>Date.now()-36e5).sort((x,y)=>x.t-y.t);
const V={
home(){const today=dk(Date.now()),T=[...R.values()].filter(r=>F[r.type]?.a&&dk(r.t)===today).sort(byNew),w=T.filter(r=>r.type==='water').reduce((s,r)=>s+ +r.val,0),g=cfg().goal,next=upcoming()[0],H=new Date().getHours();
 const stale=!demo&&R.size>5&&Date.now()-(cfg().backup||0)>7*DAY;
 return band(H<5||H>=18?'Good evening':H<12?'Good morning':'Good afternoon',esc(fmt(Date.now(),{weekday:'long',month:'long',day:'numeric'})),1)
 +sec('How are you feeling?','',logBtns(['attack','visible','stress'])+'<button class="go" style="width:100%;margin-top:10px" data-a="logger">Log something else</button>'+`<div class="row" style="margin-top:8px"><span>Data from your apps<small>${visAge('sync')}</small></span><button data-a="sync">Sync</button></div>`)
 +sec("Today's care",'',`<div class="row"><span>Water<small>${w} of ${esc(g)} oz</small><div class="bar" style="margin-top:8px"><i style="width:${Math.min(100,w/g*100)}%"></i></div></span><button data-a="water">Add 8 oz</button></div>${meds(T)}`)
 +sec('Coming up','',next?row(next):'<p class="dim">No appointments scheduled.</p>')
 +sec('Today so far','',list(T,'Nothing logged yet. Take your time.'))
 +(stale?sec('Back up your log','','<p>It has been over a week, or you have no backup yet. If this phone is lost, a backup is the only copy.</p><div class="btns"><button class="go" data-a="backup">Make a backup</button></div>'):'')},
physical(){const L=[...R.values()].filter(r=>F[r.type]?.a==='p'&&(!filter||r.type===filter)).sort(byNew),S=sub.physical;
 return band('Physical health')+seg('physical',{log:'Log',history:'History',care:'Care',files:'Files'})
 +(S==='log'?GROUPS.map(([h,k])=>sec(h,'',logBtns(k))).join('')
 :S==='history'?`<section><label>Show<select id="filter"><option value="">Everything</option>${LOG.filter(k=>F[k].a==='p').map(k=>`<option value="${k}" ${k===filter?'selected':''}>${F[k].n}</option>`).join('')}</select></label></section><section class="card">${list(L.slice(0,80),'No entries yet.')}</section>`+(L.length>80?`<p class="dim" style="margin-top:12px">Showing the latest 80 of ${L.length}.</p>`:'')
 :S==='care'?sec('Medications',add('med'),list(all('med'),'Add what you take so you can tick off doses.'))+care('p'):files('p'))},
mental(){const T=all('stress').sort(byNew),wk=T.filter(r=>r.t>Date.now()-7*DAY),avg=wk.length?(wk.reduce((s,r)=>s+ +r.sev,0)/wk.length).toFixed(1):null,J=all('file','m').filter(r=>r.mime==='application/pdf'),S=sub.mental;
 return band('Mental health')+seg('mental',{journal:'Journal',care:'Care',files:'Files'})
 +(S==='journal'?sec('Check in with yourself','',`${avg?`<p>Your average stress this past week is ${avg} out of 10.</p>`:'<p>Notice how you feel, then write a few words.</p>'}<button class="go" style="width:100%;margin-top:14px" data-a="new" data-k="stress">Write an entry</button>`)
 +sec('Your PDF journal','<button class="link" data-a="upload" data-area="m">Import PDF</button>',J.length?J.map(r=>`<button class="row" data-a="journal" data-id="${esc(r.id)}"><span>${esc(r.what)}<small>Open a page and write below it</small></span></button>`).join(''):'<p class="dim">Import your stress journal, then write your answers page by page.</p>')
 +sec('Past entries','',list(T.slice(0,60),'No entries yet.'))
 :S==='care'?care('m'):files('m'))
 +sec('If you need someone now','','<p>In the US, call or text <a href="tel:988" style="color:var(--ct)">988</a> for the Suicide and Crisis Lifeline, any time. Call <a href="tel:911" style="color:var(--ct)">911</a> in an emergency.</p>')},
patterns(){return sub.patterns==='week'?review():patterns()},
more(){const D=visDays(),dash=cfg().dash;if(sub.more==='apps')return band('My apps')+seg('more',{apps:'Apps',tools:'Tools'})
 +sec('Visible','',`<p class="dim">${visAge()}</p>${D[0]?row(D[0]):'<p style="margin-top:6px">Bring in your symptoms, exertion, sleep and morning heart rate from Visible.</p>'}<div class="grid" style="margin-top:12px">${openA(APPS[0],'Open Visible')}<button class="go" data-a="visImport">Update my data</button>${D.length?'<button data-a="visTrend">See trends</button>':''}${dash?`<a class="btn" href="${esc(dash)}" target="_blank" rel="noopener noreferrer">Live dashboard</a>`:'<button data-a="dash">Add live dashboard</button>'}</div>${dash?'<button class="link" data-a="dash">Change dashboard link</button>':''}`)
 +sec('Your other apps','',APPS.slice(1).map(a=>`<div class="row"><span>${a[1]}<small>${a[2]}${a[0]==='balloon'?`<br>${visAge('bal')}`:''}</small></span>${a[0]==='balloon'?'<button data-a="balImport">Update</button>':''}${openA(a)}</div>`).join(''))
 +sec('Opening your apps','','<p>Visible, OneTouch and Lingo should open directly. The others need a one-time setup in Apple\u2019s Shortcuts app.</p><div class="btns"><button data-a="tapSetup">Set up the Open buttons</button></div>');
 return band('Tools')+seg('more',{apps:'Apps',tools:'Tools'})
 +sec('For your doctors','','<button class="row" data-a="summary"><span>Summary for a visit<small>Recent attacks, vitals, medications and changes</small></span></button><button class="row" data-a="letter"><span>Record request letter<small>Fill in a letter to ask a clinic for your records</small></span></button>')
 +sec('Bring in data','','<button class="row" data-a="health"><span>Apple Health export<small>Blood pressure, heart rate, glucose, water and period</small></span></button>')
 +sec('Backup','','<button class="row" data-a="backup"><span>Make a backup<small>One file, locked with your passcode</small></span></button><button class="row" data-a="restore"><span>Restore a backup<small>Adds its entries to this log</small></span></button>')
 +sec('Settings','',`<label>Daily water goal, in ounces<input id="goal" type="number" inputmode="numeric" min="1" value="${esc(cfg().goal)}"></label><div class="btns"><button data-a="lock">Lock now</button><button data-a="erase">Erase everything</button></div>`)
 +sec('Privacy','','<p class="dim">The Home Screen version has no server or analytics. What you enter is encrypted with your passcode and stored on this phone. Nobody can reset a forgotten passcode.</p>')}};
const meds=T=>{const M=all('med').filter(m=>+m.per>0);return M.length?M.map(m=>{const n=T.filter(r=>r.type==='dose'&&r.what===m.what&&r.status==='Taken').length;return`<div class="row"><span>${esc(m.what)}<small>${esc(m.val)}. ${n} of ${esc(m.per)} taken</small></span><button data-a="take" data-id="${esc(m.id)}">${n>=+m.per?'Log extra':'Taken'}</button></div>`}).join(''):'<p class="dim" style="margin-top:12px">Add daily medications under Physical, in Care.</p>'};
const files=a=>sec('Files',`<button class="link" data-a="upload" data-area="${a}">Upload</button>`,list(all('file',a).sort(byNew),'PDFs and photos go here.'));
const care=a=>{const past=all('appt',a).filter(r=>r.t<=Date.now()-36e5).sort(byNew);
 return sec('Appointments',add('appt',a),list(upcoming(a),a==='m'?'Add your therapy and psychiatry visits.':'Nothing scheduled.')+(past.length?`<details><summary style="padding:11px 0">Past visits (${past.length})</summary>${past.map(row).join('')}</details>`:''))
 +sec(a==='m'?'Therapists and psychiatry':'Doctors',add('care',a),list(all('care',a),'Add each person whose records you need.'))};

/* ---- week and month review ---- */
const range=(m,t)=>{const d=new Date(t);d.setHours(12,0,0,0);let a,b;if(m==='week'){a=new Date(d);a.setDate(d.getDate()-d.getDay());b=new Date(a);b.setDate(a.getDate()+6)}else{a=new Date(d.getFullYear(),d.getMonth(),1,12);b=new Date(d.getFullYear(),d.getMonth()+1,0,12)}const o=[];for(const x=new Date(a);x<=b;x.setDate(x.getDate()+1))o.push(dk(x));return o};
const shift=(m,t,n)=>{const d=new Date(t);if(m==='week')d.setDate(d.getDate()+7*n);else{d.setDate(1);d.setMonth(d.getMonth()+n)}return +d};
const strip=(D,o,c,max,l)=>{const w=340/D.length,mx=max||Math.max(...Object.values(o),1);return`<svg viewBox="0 0 340 92" width="100%" role="img" aria-label="${esc(l)}" style="display:block;margin:6px 0 2px">${D.map((d,i)=>{const v=o[d],h=v===undefined?0:Math.max(3,v/mx*66),x=i*w,W=Math.min(26,w*.62),day=new Date(d+'T12:00');return`<rect x="${x+(w-W)/2}" y="${70-(h||2)}" width="${W}" height="${h||2}" rx="${Math.min(6,W/3,(h||2)/2)}" style="fill:var(${h?c:'--line'})"/>${D.length<8?`<text x="${x+w/2}" y="88" text-anchor="middle">${day.toLocaleDateString([],{weekday:'narrow'})}</text>`:i%7===0?`<text x="${x+w/2}" y="88" text-anchor="middle">${day.getDate()}</text>`:''}`}).join('')}</svg>`};
const review=()=>{const m=span_,D=range(m,anchor),B=range(m,shift(m,anchor,-1)),now=dk(Date.now()),cur=D.includes(now),before=m==='week'?'the week before':'the month before';
 const inn=X=>{const S=new Set(X),o={};for(const r of R.values())if(F[r.type]?.a){const d=dk(r.t);if(S.has(d))(o[r.type]??=[]).push(r)}return o},T=inn(D),O=inn(B),g=(X,k)=>X[k]||[];
 const avg=(a,f)=>a.length?a.reduce((x,r)=>x+ +f(r),0)/a.length:null,rd=(v,p=0)=>v===null?null:+v.toFixed(p),per=(a,f,how)=>{const o={};for(const r of a){const d=dk(r.t),v=+f(r);o[d]=how==='sum'?(o[d]||0)+v:Math.max(o[d]??-1,v)}return o};
 const line=(l,c,p,u='')=>`<div class="row"><span>${esc(l)}<small>${p===null?`No data ${before}`:c===p?`Same as ${before}`:`${esc(p)}${u} ${before}`}</small></span><b style="flex:none">${esc(c)}${u}</b></div>`;
 const cards=[],none=[],sect=(h,has,body)=>has?cards.push(sec(h,'',body())):none.push(h.toLowerCase());
 const at=g(T,'attack'),sy=g(T,'symptom'),st=g(T,'stress'),vs=g(T,'visible'),vo=g(O,'visible'),cg=g(T,'cgm'),gl=g(T,'glucose'),bp=g(T,'bp'),hr=g(T,'hr'),bw=g(T,'bowel'),fl=g(T,'flow'),ds=g(T,'dose'),mc=g(T,'medchange'),wa=g(T,'water'),fo=g(T,'food');
 const daily=a=>{const o=Object.values(per(a,r=>r.val,'sum'));return o.length?Math.round(o.reduce((x,y)=>x+y,0)/o.length):null};
 sect('Attacks',at.length||sy.length,()=>strip(D,per([...at,...sy],r=>r.sev),'--warm',10,'Worst severity each day')+`<p class="dim">Worst severity each day, out of 10</p>`+line('Attacks',at.length,g(O,'attack').length)+at.sort(byNew).slice(0,5).map(row).join(''));
 const vk=[...new Set(vs.flatMap(r=>Object.keys(r.v)))].map(k=>({k,c:rd(avg(vs.filter(r=>k in r.v),r=>r.v[k]),1),p:rd(avg(vo.filter(r=>k in r.v),r=>r.v[k]),1)}));
 sect('Visible symptoms',vk.some(x=>!visRe.test(x.k)&&x.c>0),()=>vk.filter(x=>!visRe.test(x.k)&&x.c>0).sort((a,b)=>b.c-a.c).slice(0,8).map(x=>line(x.k,x.c,x.p)).join('')+'<p class="dim" style="margin-top:8px">Daily averages on Visible\u2019s own scale. Showing the highest 8.</p><div class="btns"><button data-a="visTrend">See trends</button></div>');
 sect('Sleep and recovery',vk.some(x=>visRe.test(x.k)),()=>vk.filter(x=>visRe.test(x.k)).sort((a,b)=>a.k<b.k?-1:1).slice(0,8).map(x=>line(x.k,x.c,x.p)).join(''));
 sect('Stress',st.length,()=>strip(D,per(st,r=>r.sev),'--cool',10,'Highest stress each day')+line('Average stress',rd(avg(st,r=>r.sev),1),rd(avg(g(O,'stress'),r=>r.sev),1),' of 10'));
 sect('Glucose',cg.length||gl.length,()=>(cg.length?strip(D,per(cg,r=>r.avg),'--c',0,'Average sensor glucose each day')+line('Sensor average',rd(avg(cg,r=>r.avg)),rd(avg(g(O,'cgm'),r=>r.avg)),' mg/dL')+`<div class="row"><span>Sensor range</span><b>${Math.min(...cg.map(r=>r.low))} to ${Math.max(...cg.map(r=>r.high))} mg/dL</b></div>`:'')+(gl.length?line(`Finger-prick average, ${gl.length} ${gl.length===1?'reading':'readings'}`,rd(avg(gl,r=>r.val)),rd(avg(g(O,'glucose'),r=>r.val)),' mg/dL'):''));
 const bs=X=>{const a=g(X,'bp');return a.length?`${rd(avg(a,r=>r.sys))}/${rd(avg(a,r=>r.dia))}`:null};
 sect('Heart and blood pressure',bp.length||hr.length,()=>(hr.length?strip(D,per(hr,r=>r.val),'--warm',0,'Average heart rate each day')+line('Average heart rate',rd(avg(hr,r=>r.val)),rd(avg(g(O,'hr'),r=>r.val)),' bpm'):'')+(bp.length?line(`Average blood pressure, ${bp.length} ${bp.length===1?'reading':'readings'}`,bs(T),bs(O)):''));
 sect('Bowel movements',bw.length,()=>{const o={};bw.forEach(r=>o[dk(r.t)]=(o[dk(r.t)]||0)+1);const c={};bw.forEach(r=>c[r.status]=(c[r.status]||0)+1);return strip(D,o,'--c',0,'Bowel movements each day')+line('Total',bw.length,g(O,'bowel').length)+Object.entries(c).sort().map(([k,n])=>`<div class="row"><span>${/^\d/.test(k)?'Type ':''}${esc(k)}</span><b>${n}</b></div>`).join('')});
 sect('Period',fl.length,()=>`<p>${new Set(fl.map(r=>dk(r.t))).size} days logged: ${[...new Set(fl.sort((a,b)=>a.t-b.t).map(r=>fmt(r.t,{weekday:'short',day:'numeric'})))].map(esc).join(', ')}</p>`);
 sect('Medications',ds.length||mc.length,()=>line('Doses taken',ds.filter(r=>r.status==='Taken').length,g(O,'dose').filter(r=>r.status==='Taken').length)+line('Doses missed',ds.filter(r=>r.status==='Missed').length,g(O,'dose').filter(r=>r.status==='Missed').length)+mc.map(row).join(''));
 sect('Food and water',fo.length||wa.length,()=>{const c={};fo.forEach(r=>new Set(tags(r.tags)).forEach(t=>c[t]=(c[t]||0)+1));return(wa.length?strip(D,per(wa,r=>r.val,'sum'),'--c',0,'Water each day')+line('Average water on logged days',daily(wa),daily(g(O,'water')),' oz'):'')+Object.entries(c).sort((a,b)=>b[1]-a[1]).slice(0,5).map(([k,n])=>`<div class="row"><span>Food tagged ${esc(k)}</span><b>${n}</b></div>`).join('')});
 const by={};for(const k in T)for(const r of T[k])(by[dk(r.t)]??=[]).push(r);
 const f=x=>fmt(x+'T12:00',{month:'short',day:'numeric'}),title=m==='week'?`${f(D[0])} to ${f(D.at(-1))}, ${D.at(-1).slice(0,4)}`:fmt(D[0]+'T12:00',{month:'long',year:'numeric'});
 return band('Patterns')+seg('patterns',{week:'My week',find:'Find patterns'})
 +`<section class="card"><div class="hd"><div><b>Data from your apps</b><p class="dim">${visAge('sync')}</p></div><button class="go" data-a="sync" style="flex:none">Sync</button></div></section>`
 +`<section><div class="hd"><button data-a="step" data-n="-1" aria-label="Earlier ${m}">Earlier</button><h2 style="text-align:center">${esc(title)}</h2><button data-a="step" data-n="1" aria-label="Later ${m}" ${cur||D[0]>now?'disabled style="opacity:.4"':''}>Later</button></div>${cur?`<p class="dim" style="text-align:center">This ${m} so far</p>`:''}<div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:10px"><label>Show<select id="r-span"><option value="week">One week</option><option value="month" ${m==='month'?'selected':''}>One month</option></select></label><label>Go to a date<input id="r-date" type="date" max="${now}" value="${dk(Math.min(anchor,Date.now()))}"></label></div></section>`
 +(cards.join('')||`<section class="card"><p>Nothing recorded for this ${m}. Sync your apps, or look at an earlier ${m}.</p></section>`)
 +(cards.length?sec('Day by day','',D.filter(d=>by[d]).reverse().map(d=>`<details><summary>${esc(fmt(d+'T12:00',{weekday:'long',month:'short',day:'numeric'}))} (${by[d].length})</summary>${by[d].sort(byNew).map(row).join('')}</details>`).join(''))+(none.length?`<p class="dim" style="margin-top:14px">Nothing recorded for: ${none.join(', ')}.</p>`:''):'')};

/* ---- patterns ---- */
const fisher=(a,b,c,d)=>{const lf=[0];for(let i=1;i<=a+b+c+d;i++)lf[i]=lf[i-1]+Math.log(i);const r1=a+b,r2=c+d,c1=a+c,n=r1+r2,P=x=>Math.exp(lf[r1]-lf[x]-lf[r1-x]+lf[r2]-lf[c1-x]-lf[r2-c1+x]-lf[n]+lf[c1]+lf[n-c1]),p0=P(a);let s=0;for(let x=Math.max(0,c1-r2);x<=Math.min(r1,c1);x++){const q=P(x);if(q<=p0*1.0000001)s+=q}return Math.min(1,s)};
const cgmMid=()=>{const a=all('cgm').map(r=>r.high).sort((x,y)=>x-y);return a[Math.floor((a.length-1)/2)]||0};
const visKeys=()=>[...new Set(all('visible').flatMap(r=>Object.keys(r.v)))].sort();
const analyze=(out,n)=>{const D=days(n),by={};for(const r of R.values())if(F[r.type]?.a)(by[dk(r.t)]??=[]).push(r);
 const vk=out.startsWith('v:')?out.slice(2):'',md=k=>meds_[k]??=(a=>a.length?a[Math.floor((a.length-1)/2)]:0)(D.flatMap(d=>(by[d]||[]).filter(r=>r.type==='visible'&&k in r.v).map(r=>+r.v[k])).sort((x,y)=>x-y)),meds_={},base=D.filter(d=>by[d]?.some(r=>vk?r.type==='visible'&&vk in r.v:!r.src)),noon=d=>new Date(d+'T12:00').getTime(),prev=(d,k=1)=>dk(addD(noon(d),-k)),near=(d,f)=>[d,prev(d)].some(x=>by[x]?.some(f));
 const hit=d=>!!by[d]?.some(r=>out==='attack'?r.type==='attack':vk?r.type==='visible'&&r.v[vk]>md(vk):r.type==='symptom'&&String(r.what).trim().toLowerCase()===out);
 const flow=new Set([...all('flow'),...all('visible').filter(r=>Object.keys(r.v).some(k=>/period|menstr/i.test(k)&&r.v[k]>0))].map(r=>dk(r.t))),starts=[...flow].filter(d=>!Array.from({length:10},(_,i)=>prev(d,i+1)).some(x=>flow.has(x)));
 const pre=new Set(starts.flatMap(d=>[1,2,3,4,5].map(i=>prev(d,i)))),chg={};for(const r of all('medchange'))for(let i=0;i<14;i++)(chg[String(r.what)+' '+String(r.status).toLowerCase()]??=new Set()).add(dk(addD(r.t,i)));
 const g=cfg().goal,gm=cgmMid(),X=[['Stress was 7 or higher that day or the day before',d=>near(d,r=>r.type==='stress'&&+r.sev>=7),d=>near(d,r=>r.type==='stress')],
 ['On your period',d=>flow.has(d),()=>flow.size],['The 5 days before your period',d=>pre.has(d),()=>starts.length],
 ['Water was under half your goal',d=>by[d].filter(r=>r.type==='water').reduce((s,r)=>s+ +r.val,0)<g/2,d=>by[d].some(r=>r.type==='water')],
 ['Sensor glucose peaked above your usual high that day',d=>by[d].some(r=>r.type==='cgm'&&r.high>gm),d=>by[d].some(r=>r.type==='cgm')],
 ['Sensor glucose dropped below 70 that day',d=>by[d].some(r=>r.type==='cgm'&&r.low<70),d=>by[d].some(r=>r.type==='cgm')],
 ['Loose bowel movement (type 6 or 7) that day or the day before',d=>near(d,r=>r.type==='bowel'&&/^[67]/.test(r.status)),d=>near(d,r=>r.type==='bowel')],
 ['Hard bowel movement (type 1 or 2) that day or the day before',d=>near(d,r=>r.type==='bowel'&&/^[12]/.test(r.status)),d=>near(d,r=>r.type==='bowel')],
 ['Missed a dose that day or the day before',d=>near(d,r=>r.type==='dose'&&r.status==='Missed'),d=>near(d,r=>r.type==='dose')]];
 for(const t of new Set(all('food').flatMap(r=>tags(r.tags))))X.push([`Ate food tagged “${t}” that day or the day before`,d=>near(d,r=>r.type==='food'&&tags(r.tags).includes(t)),d=>near(d,r=>r.type==='food')]);
 for(const k of visKeys())if(k!==vk&&/exert|activ|demand|sleep|crash|infection/i.test(k))X.push([/crash|infection/i.test(k)?`Visible: ${k} the day before`:`Visible: ${k} was above your usual the day before`,d=>!!by[prev(d)]?.some(r=>r.type==='visible'&&r.v[k]>(/crash|infection/i.test(k)?0:md(k))),d=>!!by[prev(d)]?.some(r=>r.type==='visible'&&k in r.v)]);
 for(const k in chg)X.push([`Within 2 weeks of: ${k}`,d=>chg[k].has(d),()=>true]);
 const res=X.map(([l,f,ok])=>{const B=base.filter(ok);let a=0,b=0,c=0,e=0;for(const d of B)f(d)?(hit(d)?a++:b++):(hit(d)?c++:e++);return{l,a,n1:a+b,c,n2:c+e,p:fisher(a,b,c,e)}}).filter(r=>r.n1>=5&&r.n2>=5).sort((x,y)=>x.p-y.p);
 return{res,base:base.length,hits:base.filter(hit).length}};
const patterns=()=>{const outs=[...new Set(all('symptom').map(r=>String(r.what).trim().toLowerCase()).filter(Boolean))];const vs=visKeys();if(outcome!=='attack'&&!outs.includes(outcome)&&!(outcome.startsWith('v:')&&vs.includes(outcome.slice(2))))outcome='attack';
 const{res,base,hits}=analyze(outcome,span),nm=outcome==='attack'?'an attack':outcome.startsWith('v:')?esc(outcome.slice(2))+' above your usual':esc(outcome);
 return band('Patterns')+seg('patterns',{week:'My week',find:'Find patterns'})
 +sec('Your last 30 days','',waves())
 +`<section><h2>What tends to happen together</h2><p class="dim">${hits} of ${base} logged days had ${nm}.</p></section>`
 +`<section style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:12px"><label>Look at<select id="outcome"><option value="attack">Attacks</option>${outs.map(o=>`<option ${o===outcome?'selected':''}>${esc(o)}</option>`).join('')}${vs.length?`<optgroup label="From Visible">${vs.map(k=>`<option value="${esc('v:'+k)}" ${'v:'+k===outcome?'selected':''}>${esc(k)}</option>`).join('')}</optgroup>`:''}</select></label><label>Over<select id="span">${[30,90,180,365].map(n=>`<option value="${n}" ${n===span?'selected':''}>${n} days</option>`).join('')}</select></label></section>`
 +(res.length?res.map(r=>{const q=Math.round(r.a/r.n1*100),w=Math.round(r.c/r.n2*100);return`<div class="find card"><h2>${esc(r.l)}</h2><div class="cmp"><span>Those days</span><div class="bar"><i style="width:${q}%"></i></div><span>${q}% (${r.a}/${r.n1})</span><span>Other days</span><div class="bar o"><i style="width:${w}%"></i></div><span>${w}% (${r.c}/${r.n2})</span></div><p class="dim">${r.p<.01?(q>w?'More common on those days. Worth mentioning to your doctor.':'Less common on those days. Worth mentioning to your doctor.'):'This difference could easily be chance.'}</p></div>`}).join(''):'<section><p>Not enough to compare yet. Each comparison needs at least 5 logged days with the trigger and 5 without it.</p></section>')
 +'<section><p class="dim">These show what happened together, not what caused it. Comparing many triggers will turn up some false leads. Do not change a medication because of this page without talking to your doctor. Days with nothing logged are left out, so log good days too.</p></section>'};
const ICON={home:['Today','M3 11l9-8 9 8v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z'],physical:['Physical','M2 12h5l3-8 4 16 3-8h5'],mental:['Mental','M4 4h13a3 3 0 0 1 3 3v13H7a3 3 0 0 1-3-3zM8 9h8M8 13h5'],patterns:['Patterns','M5 20v-7M12 20V4M19 20v-11'],more:['Apps','M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z']};
const draw=()=>{const m=$('main');document.body.className=tab==='mental'?'mind':tab==='physical'?'physical':'';m.innerHTML=V[tab]()+'</div>';$('nav').innerHTML=Object.entries(ICON).map(([k,[n,d]])=>`<button data-a="tab" data-k="${k}" ${k===tab?'aria-current="page"':''}><svg viewBox="0 0 24 24" aria-hidden="true"><path d="${d}"/></svg>${n}</button>`).join('')};

/* ---- sheets ---- */
const sheet=(h,mind)=>{const s=$('sheet');s.className=mind?'mind':'';s.innerHTML=h;if(!s.open)s.showModal();s.scrollTop=0};
const close=()=>$('sheet').open&&$('sheet').close();
$('sheet').addEventListener('close',()=>{$('sheet').innerHTML=''});
let cur=null;
const form=(k,id,pre={})=>{const old=id&&R.get(id),dr=!id&&drafts[k]||{},r={...pre,...old,...dr};if(dr.pdf&&!pre.pdf)pre={...pre,pdf:dr.pdf,page:dr.page};if(!r.area&&pre.area)r.area=pre.area;cur={k,id,pre,photo:null};
 const names=k==='dose'||k==='medchange'?all('med').map(m=>m.what):k==='appt'?all('care').map(m=>m.what):k==='symptom'||k==='attack'?[...new Set(all(k).map(m=>m.what))]:[];
 const fld=([n,l,t,o])=>{const v=r[n]??'',i='f-'+n;
  if(t==='range')return`<label>${l}<output id="o-${n}" style="font-size:30px;line-height:1">${esc(v===''?5:v)}</output><input id="${i}" name="${n}" type="range" min="0" max="10" value="${esc(v===''?5:v)}"></label>`;
  if(t==='area')return`<label>${l}<textarea id="${i}" name="${n}">${esc(v)}</textarea></label>`;
  if(t==='sel')return`<label>${l}<select id="${i}" name="${n}">${o.map(x=>`<option ${x===v?'selected':''}>${esc(x)}</option>`).join('')}</select></label>`;
  if(t==='area2')return`<label>${l}<select id="${i}" name="${n}"><option value="p">Physical health</option><option value="m" ${v==='m'?'selected':''}>Mental health</option></select></label>`;
  if(t==='photo')return`<label>${l}<input id="${i}" type="file" accept="image/*"></label>${old?.blob?`<button type="button" data-a="photo" data-id="${esc(id)}">See saved photo</button>`:''}`;
  return`<label>${l}<input id="${i}" name="${n}" type="${t}" value="${esc(v)}" ${t==='number'?'inputmode="decimal" step="any" min="0" '+(n==='mins'?'':'required'):''} ${n==='what'?'required':''} ${n==='what'&&names.length?'list="names"':''} autocomplete="off"></label>`};
 sheet(`<form id="form"><div class="hd"><h2>${old?'Edit':'New'}: ${F[k].n.toLowerCase()}</h2><button type="button" class="link" data-a="close">Cancel</button></div>${F[k].f.map(fld).join('')}<datalist id="names">${names.map(n=>`<option value="${esc(n)}">`).join('')}</datalist>${timed(k)?`<label>${k==='file'?'Date of file':'Date and time'}<input id="f-t" type="datetime-local" required value="${dr.t||local(old?.t||Date.now())}"></label>`:''}${k==='care'&&/^https?:\/\//i.test(r.url||'')?`<a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">Open portal</a>`:''}${k==='care'&&r.tel?`<a href="tel:${esc(r.tel)}">Call ${esc(r.tel)}</a>`:''}<button class="go">Save</button>${old?`${k==='appt'?`<button type="button" data-a="ics" data-id="${esc(id)}">Add to iPhone Calendar</button>`:''}<button type="button" data-a="del" data-id="${esc(id)}">Delete</button>`:''}</form>`,F[k].a==='m'||r.area==='m');cur.touched=!!dr.t};
const values=()=>{const o={};for(const e of $('form').elements)if(e.name)o[e.name]=e.value;return o};
const saveDraft=()=>{if(!cur||cur.id||!$('form'))return;drafts[cur.k]={...cur.pre,...values(),...(cur.touched?{t:$('f-t').value}:{})};hot();clearTimeout(saveDraft.t);if(!demo)saveDraft.t=setTimeout(flush,700)};
const flush=()=>{clearTimeout(saveDraft.t);if(key)return put({id:'drafts',type:'drafts',d:drafts}).catch(()=>{})};
const dropDraft=k=>{if(k in drafts){delete drafts[k];if(!demo)flush()}};
document.addEventListener('input',e=>{if(e.target.type==='range')$('o-'+e.target.name).textContent=e.target.value;if(e.target.id==='f-t')cur.touched=true;if(e.target.closest('#form'))saveDraft()});
document.addEventListener('submit',e=>{e.preventDefault();if(e.target.id==='form')save().catch(fail);if(e.target.id==='enter')enter().catch(gateFail)});
const fail=e=>{console.error(e);say(e?.name==='QuotaExceededError'?'Not saved. This phone has run out of storage for the app.':'That did not work: '+(e?.message||e))};
const save=async()=>{const{k,id}=cur,btn=$('form').querySelector('button.go');btn.disabled=true;try{const old=R.get(id),r={...cur.pre,...old,...values(),id:id||uid(),type:k};delete r.src;
 if(timed(k))r.t=id||cur.touched?+new Date($('f-t').value):Date.now();if(old&&$('f-t')&&!cur.touched)r.t=old.t;
 if(k==='care'&&r.url&&!/^https?:\/\//i.test(r.url))r.url='https://'+r.url;
 for(const[n,,t]of F[k].f)if(t==='number'&&r[n]!=='')r[n]=+r[n];
 const ph=$('f-photo')?.files[0];if(ph){const b=uid();await putBlob(b,await shrink(ph));if(old?.blob&&!demo)await write('blobs',old.blob);r.blob=b;r.mime='image/jpeg'}
 await put(r);dropDraft(k);cur=null;close();draw();say('Saved')}finally{btn.disabled=false}};
const shrink=async f=>{const u=URL.createObjectURL(f),i=new Image();try{i.src=u;await i.decode();const s=Math.min(1,1400/Math.max(i.naturalWidth,i.naturalHeight)),c=document.createElement('canvas');c.width=i.naturalWidth*s;c.height=i.naturalHeight*s;c.getContext('2d').drawImage(i,0,0,c.width,c.height);return await(await new Promise(y=>c.toBlob(y,'image/jpeg',.82))).arrayBuffer()}finally{URL.revokeObjectURL(u)}};
const pick=(accept,many)=>new Promise(y=>{const i=document.createElement('input');i.type='file';i.accept=accept;i.multiple=!!many;i.style.display='none';document.body.append(i);i.onchange=()=>{y(many?[...i.files]:i.files[0]);i.remove()};i.oncancel=()=>{y();i.remove()};i.click()});
const deliver=(name,blob)=>{if(demo)return say('Saving files works in the Home Screen version.');const f=new File([blob],name,{type:blob.type});deliver.f=f;sheet(`<div class="pad"><h2>Your file is ready</h2><p>${esc(name)}, ${(blob.size/1048576).toFixed(1)} MB. Choose where to keep it. iCloud Drive or another cloud folder means it leaves this phone.</p><button class="go" data-a="share">Save or share</button><button data-a="close">Close</button></div>`)};

/* ---- PDF pages ---- */
const script=s=>new Promise((y,n)=>{const e=document.createElement('script');e.src=s;e.onload=y;e.onerror=()=>n(new Error('The PDF reader did not load'));document.head.append(e)});
let pdf=null;
const loadPdf=async id=>{if(pdf?.id===id)return pdf.doc;if(!window.pdfjsLib){await script('pdf.min.js');await script('pdf.worker.min.js')}const doc=await pdfjsLib.getDocument({data:new Uint8Array((await getBlob(id)).slice(0)),isEvalSupported:false}).promise;pdf?.doc.destroy();pdf={id,doc};return doc};
const page=async(c,id,n)=>{const doc=await loadPdf(id),pg=await doc.getPage(n),v=pg.getViewport({scale:1}),s=Math.min(3,1200/v.width),w=pg.getViewport({scale:s});c.width=w.width;c.height=w.height;await pg.render({canvasContext:c.getContext('2d'),viewport:w}).promise};
const view=async(id,n=1)=>{const r=R.get(id);if(!r.blob)return form('file',id);
 if(r.mime!=='application/pdf'){const u=URL.createObjectURL(new Blob([await getBlob(r.blob)],{type:r.mime}));sheet(`<div class="pad"><div class="hd"><h2>${esc(r.what)}</h2><button class="link" data-a="close">Close</button></div><img src="${u}" alt="${esc(r.what)}">${r.type==='file'?`<button data-a="edit" data-id="${esc(id)}">Edit details</button>`:''}</div>`);return}
 const doc=await loadPdf(r.blob);sheet(`<div class="pad"><div class="hd"><h2>${esc(r.what)}</h2><button class="link" data-a="close">Close</button></div>${pager('view',id,n,doc.numPages)}<canvas id="pg"></canvas><button data-a="edit" data-id="${esc(id)}">Edit details</button></div>`,r.area==='m');await page($('pg'),r.blob,n)};
const pager=(a,id,n,m)=>`<div class="hd"><button type="button" data-a="${a}" data-id="${esc(id)}" data-n="${n-1}" ${n<2?'disabled':''}>Back</button><span>Page ${n} of ${m}</span><button type="button" data-a="${a}" data-id="${esc(id)}" data-n="${n+1}" ${n>=m?'disabled':''}>Next</button></div>`;
const journal=async(id,n)=>{const r=R.get(id);n=n||r.last||1;const doc=await loadPdf(r.blob);if(r.last!==n)await put({...r,last:n});
 const same=drafts.stress?.pdf===id&&drafts.stress?.page===n;if(drafts.stress&&!same&&drafts.stress.what)say('You have an unfinished stress entry. It is filled in below.');
 form('stress',null,{pdf:id,page:n});const d=document.createElement('div');d.style.cssText='display:grid;gap:12px';d.innerHTML=pager('journal',id,n,doc.numPages)+'<canvas id="pg"></canvas>';$('form').querySelector('.hd').after(d);
 const past=all('stress').filter(s=>s.pdf===id&&s.page===n).sort(byNew);if(past.length)$('form').insertAdjacentHTML('beforeend',`<h2>Earlier answers on this page</h2>${past.map(row).join('')}`);
 await page($('pg'),r.blob,n)};

/* ---- Apple Health ---- */
const health=async(f,prog)=>{let stream=f.stream();if(!/\.xml$/i.test(f.name)){const tail=new DataView(await f.slice(Math.max(0,f.size-65557)).arrayBuffer());let e=tail.byteLength-22;while(e>=0&&tail.getUint32(e,true)!==0x06054b50)e--;if(e<0)throw new Error('this is not an Apple Health export');
  const cd=new DataView(await f.slice(tail.getUint32(e+16,true),tail.getUint32(e+16,true)+tail.getUint32(e+12,true)).arrayBuffer());let o=0,hit=null;while(o+46<=cd.byteLength&&cd.getUint32(o,true)===0x02014b50){const nl=cd.getUint16(o+28,true),nm=dec.decode(new Uint8Array(cd.buffer,o+46,nl)),size=cd.getUint32(o+20,true);if(/\.xml$/i.test(nm)&&!/_cda\.xml$/i.test(nm)&&(!hit||size>hit.size))hit={m:cd.getUint16(o+10,true),size,at:cd.getUint32(o+42,true)};o+=46+nl+cd.getUint16(o+30,true)+cd.getUint16(o+32,true)}
  if(!hit||hit.size===0xffffffff)throw new Error('no readable health data was found in the file');const h=new DataView(await f.slice(hit.at,hit.at+30).arrayBuffer()),s=hit.at+30+h.getUint16(26,true)+h.getUint16(28,true);stream=f.slice(s,s+hit.size).stream();if(hit.m===8)stream=stream.pipeThrough(new DecompressionStream('deflate-raw'))}
 const K={HKQuantityTypeIdentifierBloodPressureSystolic:'sys',HKQuantityTypeIdentifierBloodPressureDiastolic:'dia',HKQuantityTypeIdentifierHeartRate:'hr',HKQuantityTypeIdentifierBloodGlucose:'glu',HKQuantityTypeIdentifierDietaryWater:'wat',HKCategoryTypeIdentifierMenstrualFlow:'flow'};
 const hr={},wat={},bp={},glu={},out=[],min=Date.now()-2*365*DAY,at=(s,n)=>s.match(new RegExp(' '+n+'="([^"]*)"'))?.[1],rd=stream.getReader(),td=new TextDecoder();let buf='',seen=0;
 const one=s=>{const k=K[at(s,'type')];if(!k)return;const d=at(s,'startDate')||'',m=d.match(/^(\S+) (\S+) ([+-]\d\d)(\d\d)$/),t=m?+new Date(`${m[1]}T${m[2]}${m[3]}:${m[4]}`):NaN;if(!(t>min))return;const raw=at(s,'value'),v=+raw,u=at(s,'unit')||'',day=dk(t);
  if(k==='flow'){const n=/Light/.test(raw)?'Light':/Medium/.test(raw)?'Medium':/Heavy/.test(raw)?'Heavy':/None/.test(raw)?null:'Medium';if(n)out.push({id:'hk-flow-'+day,type:'flow',t,status:n,src:1})}
  else if(!isFinite(v))return;else if(k==='hr'){const h=hr[day]??=[0,0];h[0]+=v;h[1]++}
  else if(k==='wat')wat[day]=(wat[day]||0)+v*({mL:.033814,L:33.814,'fl_oz_us':1,'cup_us':8}[u]||1);
  else if(k==='glu'){const from=(at(s,'sourceName')||'').replace(/&amp;/g,'&').replace(/\u00a0/g,' ').trim();((glu[from]??={})[day]??=new Map()).set(t,Math.round(/^mmol/.test(u)?v*18.0182:v))}
  else(bp[t]??={})[k]=Math.round(v)};
 for(;;){const{done,value}=await rd.read();buf+=done?td.decode():td.decode(value,{stream:true});let i=0;for(;;){const a=buf.indexOf('<Record ',i);if(a<0){i=Math.max(i,buf.length-8);break}const b=buf.indexOf('>',a);if(b<0){i=a;break}one(buf.slice(a,b));i=b;if(++seen%50000===0)prog(seen)}buf=buf.slice(i);if(done)break}
 const noon=d=>+new Date(d+'T12:00');
 for(const from in glu){const sensor=/lingo|libre|dexcom|stelo/i.test(from)||Object.values(glu[from]).some(m=>m.size>24);for(const d in glu[from]){const m=[...glu[from][d]].sort((a,b)=>a[0]-b[0]);if(!sensor){for(const[t,val]of m)out.push({id:'hk-glu-'+t,type:'glucose',t,val,status:'Other',from,src:1});continue}
  const V=m.map(x=>x[1]);out.push({id:'hk-cgm-'+d+'-'+from,type:'cgm',t:noon(d),from,avg:Math.round(V.reduce((a,b)=>a+b,0)/V.length),low:Math.min(...V),high:Math.max(...V),pts:m,src:1})}}
 for(const d in hr)out.push({id:'hk-hr-'+d,type:'hr',t:noon(d),val:Math.round(hr[d][0]/hr[d][1]),src:1});for(const d in wat)out.push({id:'hk-wat-'+d,type:'water',t:noon(d),val:Math.round(wat[d]),src:1});for(const t in bp)if(bp[t].sys&&bp[t].dia)out.push({id:'hk-bp-'+t,type:'bp',t:+t,...bp[t],src:1});
 let n=0;for(const r of out){const o=R.get(r.id);if(!o||JSON.stringify(o)!==JSON.stringify(r)){await put(r);n++}}return n};

/* ---- Visible export (CSV) ---- */
const csv=t=>{t=t.replace(/^\uFEFF/,'');const l=t.slice(0,(t.indexOf('\n')+1)||t.length),sep=[',',';','\t'].sort((a,b)=>l.split(b).length-l.split(a).length)[0],out=[];let r=[],c='',q=false;
 for(let i=0;i<t.length;i++){const x=t[i];if(q){if(x==='"'){if(t[i+1]==='"'){c+='"';i++}else q=false}else c+=x}else if(x==='"'&&c==='')q=true;else if(x===sep){r.push(c);c=''}else if(x==='\n'||x==='\r'){if(x==='\r'&&t[i+1]==='\n')i++;r.push(c);out.push(r);r=[];c=''}else c+=x}
 if(c||r.length){r.push(c);out.push(r)}return out.map(a=>a.map(v=>v.trim())).filter(a=>a.some(Boolean))};
const guess=(H,rows)=>{const f=re=>H.findIndex(h=>re.test(h)),name=f(/tracker.?name|^name$|^tracker$|symptom|metric|^item$|question/i),val=f(/value|rating|answer|^score$/i),long=name>=0&&val>=0&&name!==val;let date=f(/date|day|time/i);if(date<0)date=0;
 const ds=rows.map(r=>r[date]||'').map(d=>d.match(/^(\d{1,2})[\/.\-](\d{1,2})[\/.\-]\d{4}/)).filter(Boolean),order=ds.some(m=>+m[1]>12)?'dmy':'mdy',unsure=ds.length>0&&!ds.some(m=>+m[1]>12||+m[2]>12);return{long,date,name:Math.max(0,name),val:Math.max(0,val),order,slash:ds.length>0,unsure}};
const day=(x,order)=>{let m=String(x||'').match(/^(\d{4})[-\/.](\d{1,2})[-\/.](\d{1,2})/),y,mo,d;if(m)[,y,mo,d]=m;else if(m=String(x||'').match(/^(\d{1,2})[\/.\-](\d{1,2})[\/.\-](\d{4})/)){y=m[3];[mo,d]=order==='dmy'?[m[2],m[1]]:[m[1],m[2]]}else{const t=/[a-z]{3}/i.test(x)&&/\d{4}/.test(x)?Date.parse(x):NaN;return isNaN(t)?null:dk(t)}
 const D=new Date(y,mo-1,d);return D.getMonth()===mo-1&&D.getDate()===+d?dk(D):null};
const parseVis=(H,rows,M)=>{const out=new Map();let skipped=0;const add=(d,n,x)=>{if(!n||x===undefined||x==='')return;let r=out.get(d);if(!r)out.set(d,r={id:'vis-'+d,type:'visible',t:+new Date(d+'T12:00'),v:Object.create(null),notes:[],src:1});const k=/^(true|yes)$/i.test(x)?1:/^(false|no)$/i.test(x)?0:x==='-'?NaN:Number(x.replace(/%$/,''));if(isFinite(k))r.v[n]=k;else if(x!=='-')r.notes.push(/note/i.test(n)?x:`${n}: ${x}`)};
 for(const r of rows){const d=day(r[M.date],M.order);if(!d){skipped++;continue}if(M.long)add(d,r[M.name],r[M.val]);else r.forEach((x,i)=>{if(i!==M.date)add(d,H[i],x)})}
 return{days:[...out.values()].map(r=>({...r,v:{...r.v}})),skipped}};
let vis=null,queue=null;
const finish=async m=>{if(queue){queue.res.push(m);return nextFile()}close();draw();say(m)};
const nextFile=async()=>{const f=queue.files.shift();if(!f){const q=queue;queue=null;if(q.ok)await put({...cfg(),sync:{at:Date.now()}});anchor=Date.now();draw();sheet(`<div class="pad"><h2>${q.ok?'Sync finished':'Nothing was synced'}</h2><div>${q.res.map(r=>`<div class="row"><span>${esc(r)}</span></div>`).join('')}</div>${q.ok?'<p class="dim">You can delete the exported files from the Files app now. Those copies are not locked.</p><button class="go" data-a="week">See my week</button><button data-a="backup">Make a backup</button>':'<button data-a="sync">Try again</button>'}<button data-a="close">Close</button></div>`);return}
 try{sheet(`<div class="pad"><h2>Reading ${esc(f.name)}</h2><p id="prog">Keep this screen open.</p></div>`);const pk=dec.decode(new Uint8Array(await f.slice(0,2).arrayBuffer()))==='PK';if(pk||/\.xml$/i.test(f.name))return await healthLoad(f);const h=(await f.slice(0,4000).text()).split(/\r?\n/)[0];if(/bristol|stool.?type/i.test(h))return await balLoad(f);if(/tracker|observation/i.test(h)||cfg().vis?.head===csv(h)[0]?.join('\n'))return await visLoad(f);throw new Error('not recognized as a file from Visible, Balloon or Apple Health')}
 catch(e){console.error(e);queue.res.push(`${f.name}: ${e.message}`);return nextFile()}};
const healthLoad=async f=>{const n=await health(f,c=>{$('prog')&&($('prog').textContent=`${c.toLocaleString()} records checked. Keep this screen open.`)});await put({...cfg(),hk:{at:Date.now()}});if(queue)queue.ok=true;return finish(`Apple Health: ${n?n+' added or updated':'already up to date'}`)};

const visCheck=()=>{const{H,rows,M}=vis,{days:D,skipped}=parseVis(H,rows,M),L=D.sort(byNew)[0],opt=(id,l,v)=>`<label>${l}<select id="${id}">${H.map((h,i)=>`<option value="${i}" ${i===v?'selected':''}>${esc(h||'Column '+(i+1))}</option>`).join('')}</select></label>`;
 sheet(`<div class="pad"><div class="hd"><h2>Does this look right?</h2><button class="link" data-a="close">Cancel</button></div><p>Found ${D.length} days${skipped?`. ${skipped} rows have no date the app can read and will be left out`:''}.</p>${L?`<div class="card" style="background:var(--soft)"><p>Latest day: ${esc(fmt(L.t,{dateStyle:'long'}))}</p><p class="dim">${esc(Object.entries(L.v).slice(0,8).map(([k,v])=>`${k}: ${v}`).join(', '))}</p></div>`:'<p>No days were recognized. Try the choices below.</p>'}
 <details ${L&&!M.unsure?'':'open'}><summary>Change how the file is read</summary><div style="display:grid;gap:14px"><label>Layout<select id="v-long"><option value="1">One row for each item</option><option value="0" ${M.long?'':'selected'}>One column for each item</option></select></label>${opt('v-date','Date column',M.date)}${M.long?opt('v-name','Item name column',M.name)+opt('v-val','Value column',M.val):''}${M.slash?`<label>Date order<select id="v-order"><option value="mdy">Month first</option><option value="dmy" ${M.order==='dmy'?'selected':''}>Day first</option></select></label>`:''}</div></details>
 <button class="go" data-a="visSave" ${D.length?'':'disabled'}>Bring in ${D.length} days</button></div>`)};
const visSave=async()=>{const{H,rows,M}=vis,{days:D}=parseVis(H,rows,M);let n=0;for(const r of D){const o=R.get(r.id);if(!o||JSON.stringify(o)!==JSON.stringify(r)){await put(r);n++}}await put({...cfg(),vis:{at:Date.now(),head:H.join('\n'),M}});vis=null;if(queue)queue.ok=true;return finish((queue?'Visible: ':'')+(n?`${n} ${n===1?'day':'days'} added or changed`:queue?'already up to date':'Already up to date'))};
const visLoad=async f=>{const a=csv(await f.text());if(a.length<2)throw new Error('this file has no rows to read');const[H,...rows]=a,old=cfg().vis;vis={H,rows,M:guess(H,rows)};if(old?.head===H.join('\n')){vis.M=old.M;if(parseVis(H,rows,old.M).days.length)return visSave()}visCheck()};
const visTrend=(n=30)=>{const K=visKeys();if(!K.includes(vt))vt=K.find(k=>/fatigue/i.test(k))||K.find(k=>!visRe.test(k))||K[0];const D=days(n),o={};for(const r of all('visible'))if(vt in r.v)o[dk(r.t)]=+r.v[vt];const V=D.filter(d=>d in o).map(d=>o[d]),mx=Math.max(...V,0),mn=/heart|hrv|variab|rate/i.test(vt)&&V.length?Math.min(...V)*.8:0,w=340/n;
 sheet(`<div class="pad"><div class="hd"><h2>Visible trends</h2><button class="link" data-a="close">Close</button></div><label>Show<select id="vt">${K.map(k=>`<option ${k===vt?'selected':''}>${esc(k)}</option>`).join('')}</select></label><label>Over<select id="vn">${[30,90].map(x=>`<option value="${x}" ${x===n?'selected':''}>${x} days</option>`).join('')}</select></label>${V.length?`<svg viewBox="0 0 340 150" width="100%" role="img" aria-label="${esc(vt)} by day">${D.map((d,i)=>{if(!(d in o))return'';const h=mx>mn?Math.max(2,(o[d]-mn)/(mx-mn)*120):2;return`<rect x="${i*w+w*.15}" y="${126-h}" width="${w*.7}" height="${h}" rx="${Math.min(3,w*.35)}" style="fill:var(--c)"/>`}).join('')}<text x="0" y="146">${n} days ago</text><text x="340" y="146" text-anchor="end">Today</text></svg><p>Average ${+(V.reduce((a,b)=>a+b,0)/V.length).toFixed(1)}, highest ${mx}, from ${V.length} days. Gaps are days without a value.</p>`:'<p>No values in this period.</p>'}</div>`)};

/* ---- Balloon export (CSV) ---- */
const BR=F.bowel.f[0][3],BW=[/hard|pellet|separate|nuts/i,/lumpy/i,/crack/i,/smooth|snake/i,/blob|soft/i,/mush|fluffy|ragged/i,/liquid|water/i];
const bristol=x=>{const m=String(x).match(/(?:^|\D)([1-7])(?:\D|$)/);if(m)return BR[m[1]-1];const i=BW.findIndex(r=>r.test(x));return i<0?String(x):BR[i]};
const stamp=x=>{const m=String(x||'').match(/^(\d{4})-(\d{1,2})-(\d{1,2})(?:[ T](\d{1,2}):(\d{2}))?/);if(!m)return NaN;return+new Date(m[1],m[2]-1,m[3],m[4]??12,m[5]??0)};
let bal=null;
const balLoad=async f=>{const[H,...rows]=csv(await f.text());const b=H?.findIndex(h=>/bristol|stool.?type/i.test(h))??-1,d=H?.findIndex((h,i)=>rows.length&&rows.filter(r=>!isNaN(stamp(r[i]))).length>rows.length*.8)??-1;if(b<0||d<0)throw new Error('this does not look like a Balloon export');
 const seen={},out=[],map={};let skipped=0;for(const r of rows){const t=stamp(r[d]);if(isNaN(t)){skipped++;continue}const k='bal-'+local(t),n=seen[k]=(seen[k]||0)+1,o={id:n>1?k+'-'+n:k,type:'bowel',t,status:bristol(r[b]),src:1,extra:{}};map[r[b]]=o.status;H.forEach((h,i)=>{if(i===d||i===b||!r[i])return;if(/^colou?r$/i.test(h))o.color=r[i];else if(/^size$/i.test(h))o.size=r[i];else if(/^notes?$/i.test(h))o.note=r[i];else o.extra[h||'Column '+(i+1)]=r[i]});out.push(o)}
 if(!out.length)throw new Error('no entries were found in this file');bal=out;if(queue&&cfg().bal&&!skipped&&out.every(r=>BR.includes(r.status)))return balSave();const T=out.map(r=>r.t).sort((x,y)=>x-y);
 sheet(`<div class="pad"><div class="hd"><h2>Does this look right?</h2><button class="link" data-a="close">Cancel</button></div><p>Found ${out.length} entries, from ${esc(fmt(T[0],{dateStyle:'medium'}))} to ${esc(fmt(T.at(-1),{dateStyle:'medium'}))}.${skipped?` ${skipped} rows without a readable date will be left out.`:''}</p><div><p class="dim">How stool types will appear</p>${Object.entries(map).sort((x,y)=>x[1]<y[1]?-1:1).map(([a,c])=>`<div class="row"><span>${esc(a||'(blank)')}</span><b>${esc(BR.includes(c)?'Type '+c:'Kept as written')}</b></div>`).join('')}</div><button class="go" data-a="balSave">Bring in ${out.length} entries</button></div>`)};
const balSave=async()=>{const ids=new Set(bal.map(r=>r.id)),T=bal.map(r=>r.t),lo=T.reduce((a,b)=>Math.min(a,b)),hi=T.reduce((a,b)=>Math.max(a,b));let n=0,gone=0;for(const r of bal){const o=R.get(r.id);if(!o||JSON.stringify(o)!==JSON.stringify(r)){await put(r);n++}}
 for(const r of all('bowel'))if(r.id.startsWith('bal-')&&!ids.has(r.id)&&r.t>=lo&&r.t<=hi){await del(r.id);gone++}
 await put({...cfg(),bal:{at:Date.now()}});bal=null;if(queue)queue.ok=true;return finish((queue?'Balloon: ':'')+(n||gone?`${n} added or changed${gone?`, ${gone} removed`:''}`:queue?'already up to date':'Already up to date'))};

/* ---- backup ---- */
const backup=async()=>{if(demo)return say('Backups work in the Home Screen version.');await flush();const parts=[],idx=[];for(const s of['recs','blobs']){const ks=await rq(st(s).getAllKeys());for(const k of ks){const v=await rq(st(s).get(k));idx.push([s,k,v.length]);parts.push(new Blob([v]))}}
 const m=await rq(st('meta').get('v')),head=enc.encode(JSON.stringify({salt:[...m.salt],check:[...m.check],idx})),len=new Uint8Array(4);new DataView(len.buffer).setUint32(0,head.length);deliver(`body-mind-backup-${dk(Date.now())}.bmlog`,new Blob(['BML1',len,head,...parts],{type:'application/octet-stream'}));deliver.bk=true};
const restore=async(f,pass)=>{if(await f.slice(0,4).text()!=='BML1')throw new Error('this is not a backup from this app');const n=new DataView(await f.slice(4,8).arrayBuffer()).getUint32(0),h=JSON.parse(await f.slice(8,8+n).text()),k=await derive(pass,new Uint8Array(h.salt));try{await unseal(k,'check',new Uint8Array(h.check))}catch{throw new Error('the passcode does not match this backup')}
 let o=8+n,c=0;for(const[s,id,l]of h.idx){const b=await unseal(k,id,new Uint8Array(await f.slice(o,o+l).arrayBuffer()));o+=l;if(s==='blobs')await putBlob(id,b);else{const r=JSON.parse(dec.decode(b));if(id!=='drafts'){await put(r);c++}}}return c};

/* ---- documents ---- */
const summary=(n=30,mind=false)=>{const S=Date.now()-n*DAY,q=t=>all(t).filter(r=>r.t>S).sort((a,b)=>a.t-b.t),av=(a,f)=>a.length?Math.round(a.reduce((s,r)=>s+ +f(r),0)/a.length):null,L=[`HEALTH SUMMARY, last ${n} days, made ${fmt(Date.now(),{dateStyle:'medium'})}`,'Self-reported by the patient.'],at=q('attack'),bp=q('bp'),hr=q('hr'),gl=q('glucose'),cg=q('cgm'),part=(h,a)=>{if(a.length)L.push('',h,...a.map(x=>'- '+x))};
 part('Medications',all('med').map(m=>`${m.what} ${m.val||''}, ${+m.per?m.per+' a day':'as needed'}`));part('Medication changes',q('medchange').map(r=>`${fmt(r.t,{dateStyle:'medium'})}: ${r.what}, ${r.status}`));
 part(`Attacks (${at.length})`,at.map(r=>`${fmt(r.t)}: ${r.what}, severity ${r.sev}${r.mins?`, ${r.mins} min`:''}${r.tags?`, possible triggers: ${r.tags}`:''}`));
 const sy={};q('symptom').forEach(r=>(sy[r.what]??=[]).push(r));part('Symptoms',Object.entries(sy).map(([k,a])=>`${k}: ${a.length} times, average severity ${av(a,r=>r.sev)}`));
 part('Vitals',[bp.length&&`Blood pressure: average ${av(bp,r=>r.sys)}/${av(bp,r=>r.dia)} from ${bp.length} readings`,hr.length&&`Heart rate: average ${av(hr,r=>r.val)} from ${hr.length} entries`,gl.length&&`Finger-prick glucose: average ${av(gl,r=>r.val)} mg/dL from ${gl.length} readings`,cg.length&&`Glucose sensor (reads fluid under the skin): average ${av(cg,r=>r.avg)}, lowest ${Math.min(...cg.map(r=>r.low))}, highest ${Math.max(...cg.map(r=>r.high))} mg/dL over ${cg.length} days`].filter(Boolean));
 const vq=q('visible'),vk=[...new Set(vq.flatMap(r=>Object.keys(r.v)))];part('From the Visible app, averages on Visible\u2019s own scales',vk.map(k=>{const a=vq.filter(r=>k in r.v);return`${k}: ${+(a.reduce((x,r)=>x+ +r.v[k],0)/a.length).toFixed(1)} over ${a.length} days`}));
 const bw={};q('bowel').forEach(r=>bw[r.status]=(bw[r.status]||0)+1);part('Bowel movements, by Bristol type',Object.entries(bw).sort().map(([k,v])=>`${k}: ${v}`));
 part('Missed doses',q('dose').filter(r=>r.status==='Missed').map(r=>`${fmt(r.t)}: ${r.what}`));
 if(mind){const s=q('stress');part('Stress',s.length?[`Average ${av(s,r=>r.sev)} of 10 from ${s.length} entries`]:[])}
 sheet(`<div class="pad"><div class="hd"><h2>Summary for a visit</h2><button class="link" data-a="close">Close</button></div><label>Period<select id="sum-n">${[14,30,90,180].map(x=>`<option value="${x}" ${x===n?'selected':''}>${x} days</option>`).join('')}</select></label><label class="ck"><input id="sum-m" type="checkbox" ${mind?'checked':''}>Include average stress</label><pre id="doc">${esc(L.join('\n'))}</pre><button class="go" data-a="copy">Copy</button></div>`)};
const letter=()=>{const C=all('care');sheet(`<div class="pad"><div class="hd"><h2>Record request letter</h2><button class="link" data-a="close">Close</button></div>${C.length?`<label>Send to<select id="l-c">${C.map(c=>`<option value="${esc(c.id)}">${esc(c.what)}</option>`).join('')}</select></label>`:'<p>Add a doctor first to have their name filled in.</p>'}<label>Your full name<input id="l-n" autocomplete="off"></label><label>Your date of birth<input id="l-b" type="date"></label><label>What you need<input id="l-w" value="All visit notes, lab results, imaging reports and medication lists"></label><pre id="doc"></pre><button class="go" data-a="copy">Copy letter</button><p class="dim">Many clinics have their own form or want proof of identity. Call the medical records office to ask how to send it.</p></div>`);fill()};
const fill=()=>{const c=R.get($('l-c')?.value),b=$('l-b').value;$('doc').textContent=`${fmt(Date.now(),{dateStyle:'long'})}

To: Medical Records, ${c?.what||'____________'}

I am requesting a copy of my health records under the HIPAA right of access (45 CFR 164.524).

Patient: ${$('l-n').value||'____________'}
Date of birth: ${b?fmt(b+'T12:00',{dateStyle:'long'}):'____________'}
Records requested: ${$('l-w').value}

Please send them electronically, as PDF files or through your patient portal. HIPAA generally requires a response within 30 days. If there is a fee, please tell me the amount first.

Signature: ____________`};

/* ---- actions ---- */
const A={sub(d){sub[d.v]=d.k;draw()},logger(){sheet(`<div class="pad"><div class="hd"><h2>What would you like to log?</h2><button class="link" data-a="close">Close</button></div>${GROUPS.map(([h,k])=>`<div><p class="dim" style="margin-bottom:8px">${h}</p>${logBtns(k)}</div>`).join('')}<div><p class="dim" style="margin-bottom:8px">Mind</p>${logBtns(['stress'])}</div></div>`)},
 tab(d){tab=d.k;draw();scrollTo(0,0);hot()},new(d){form(d.k,null,d.area?{area:d.area}:{})},edit(d){form(R.get(d.id).type,d.id)},
 sync(){const st=(k,n,h,o)=>`<details><summary><b>${n}</b> <span class="dim">${visAge(k)}</span></summary><p style="padding-bottom:10px">${h}</p>${o||''}</details>`;sheet(`<div class="pad"><div class="hd"><h2>Sync my apps</h2><button class="link" data-a="close">Close</button></div><p>Save a fresh file from each app to On My iPhone, then choose them all together. Tap an app to see how.</p><div>${st('vis','Visible','Open Profile, then Data export, then Export CSV.',openA(APPS[0],'Open Visible'))}${st('bal','Balloon','Export your data as a CSV file.',openA(APPS[2],'Open Balloon'))}${st('hk','Apple Health','In the Health app, tap your picture, then Export All Health Data. This brings in OMRON, Lingo, OneTouch, heart rate and period.')}</div><button class="go" data-a="syncPick">Choose my files</button><p class="dim">You can choose just one or two. Anything you leave out stays as it was.</p></div>`)},
 async syncPick(){const f=await pick('.csv,.zip,.xml,text/csv,text/comma-separated-values,text/plain,application/zip,text/xml',1);if(!f?.length)return;const big=x=>/\.(zip|xml)$/i.test(x.name)?1:0;queue={files:f.sort((a,b)=>big(a)-big(b)),res:[],ok:false};await nextFile()},
 week(){close();tab='patterns';sub.patterns='week';anchor=Date.now();draw();scrollTo(0,0)},
 step(d){anchor=shift(span_,anchor,+d.n);if(anchor>Date.now())anchor=Date.now();draw()},
 close(){queue=null;if(cur&&!cur.id&&$('form'))dropDraft(cur.k);cur=null;close()},
 async water(){await put({id:uid(),type:'water',t:Date.now(),val:8});draw()},async take(d){await put({id:uid(),type:'dose',t:Date.now(),what:R.get(d.id).what,status:'Taken'});draw();say('Dose logged')},
 async del(d,b){if(!b.dataset.sure){b.dataset.sure=1;b.textContent='Tap again to delete for good';return}await del(d.id);cur=null;close();draw();say('Deleted')},
 async upload(d){const f=await pick('application/pdf,image/*');if(!f)return;const mime=f.type||(/\.pdf$/i.test(f.name)?'application/pdf':'');if(mime!=='application/pdf'&&!mime.startsWith('image/'))return say('Choose a PDF or a photo.');const r={id:uid(),type:'file',blob:uid(),mime,what:f.name.replace(/\.\w+$/,''),area:d.area,t:Date.now()};await putBlob(r.blob,await f.arrayBuffer());await put(r);draw();form('file',r.id)},
 view(d){return view(d.id,+d.n||1)},photo(d){return view(d.id)},journal(d){return journal(d.id,+d.n||0)},
 async visImport(){sheet('<div class="pad"><div class="hd"><h2>Update from Visible</h2><button class="link" data-a="close">Close</button></div><ol style="margin:0;padding-left:22px"><li>In Visible, open Profile, then Data export, then Export CSV.</li><li>Save the file to On My iPhone in Files.</li><li>Come back here and choose it.</li></ol><p class="dim">The file is read on this phone. Days you changed in Visible are updated here, with no duplicates. All-day heart rate is not in the export.</p><button class="go" data-a="visPick">Choose the file</button></div>')},
 balImport(){sheet('<div class="pad"><div class="hd"><h2>Update from Balloon</h2><button class="link" data-a="close">Close</button></div><ol style="margin:0;padding-left:22px"><li>In Balloon, export your data as a CSV file.</li><li>Save it to On My iPhone in Files.</li><li>Come back here and choose it.</li></ol><p class="dim">Entries you changed or deleted in Balloon are updated here too. Log each bowel movement in one app only, so it is not counted twice.</p><button class="go" data-a="balPick">Choose the file</button></div>')},
 async balPick(){const f=await pick('.csv,text/csv,text/comma-separated-values,text/plain');queue=null;if(f)await balLoad(f)},balSave(){return balSave()},
 cgmday(d){const r=R.get(d.id),dd=dk(r.t),mid=+new Date(dd+'T00:00'),same=t=>all(t).filter(x=>dk(x.t)===dd).sort((a,b)=>a.t-b.t),G=same('glucose'),fd=same('food'),all_=[...r.pts.map(p=>p[1]),...G.map(g=>+g.val)],lo=Math.min(60,...all_)-5,hi=Math.max(150,...all_)+10,X=t=>28+(t-mid)/DAY*308,Y=v=>150-(v-lo)/(hi-lo)*135;
  let path='',last=0;for(const[t,v]of r.pts){path+=(last&&t-last<36e5?'L':'M')+X(t).toFixed(1)+' '+Y(v).toFixed(1);last=t}
  const near=g=>r.pts.reduce((a,p)=>Math.abs(p[0]-g.t)<Math.abs(a[0]-g.t)?p:a);
  sheet(`<div class="pad"><div class="hd"><h2>Glucose, ${esc(fmt(r.t,{month:'long',day:'numeric'}))}</h2><button class="link" data-a="close">Close</button></div><p>${esc(r.from||'Sensor')}: average ${esc(r.avg)}, from ${esc(r.low)} to ${esc(r.high)} mg/dL</p><svg viewBox="0 0 340 172" width="100%" role="img" aria-label="Sensor glucose through the day, with finger pricks as dots">${[70,140].map(v=>`<line x1="28" x2="336" y1="${Y(v)}" y2="${Y(v)}" style="stroke:var(--line)"/><text x="0" y="${Y(v)+4}">${v}</text>`).join('')}<path d="${path}" fill="none" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" style="stroke:var(--c)"/>${G.map(g=>`<circle cx="${X(g.t)}" cy="${Y(g.val)}" r="5" stroke-width="2" style="fill:var(--warm);stroke:var(--card)"/>`).join('')}<text x="28" y="170">12 AM</text><text x="182" y="170" text-anchor="middle">Noon</text><text x="336" y="170" text-anchor="end">12 AM</text></svg>
  ${G.length?`<div><p class="dim">Finger pricks, the orange dots</p>${G.map(g=>{const n=near(g);return`<div class="row"><span>${esc(g.val)} mg/dL<small>${Math.abs(n[0]-g.t)<=9e5?`Sensor read ${n[1]} at ${esc(fmt(n[0],{hour:'numeric',minute:'2-digit'}))}`:'No sensor reading within 15 minutes'}</small></span><time>${esc(fmt(g.t,{hour:'numeric',minute:'2-digit'}))}</time></div>`}).join('')}</div>`:''}${fd.length?`<div><p class="dim">Food that day</p>${fd.map(row).join('')}</div>`:''}<p class="dim">Sensors measure fluid under the skin, so they can trail a finger prick, mostly when glucose is changing fast.</p></div>`)},
 balday(d){const r=R.get(d.id);sheet(`<div class="pad"><div class="hd"><h2>Bowel movement</h2><button class="link" data-a="close">Close</button></div><p class="dim">${esc(fmt(r.t))}, from Balloon. To change it, edit it there and update again.</p><div>${[['Type',r.status],['Color',r.color],['Size',r.size],...Object.entries(r.extra||{}),['Notes',r.note]].filter(x=>x[1]).map(([a,b])=>`<div class="row"><span>${esc(a)}</span><b style="overflow-wrap:anywhere">${esc(b)}</b></div>`).join('')}</div></div>`)},
 async visPick(){const f=await pick('.csv,text/csv,text/comma-separated-values,text/plain');queue=null;if(f)await visLoad(f)},visSave(){return visSave()},visTrend(){visTrend()},
 visday(d){const r=R.get(d.id);sheet(`<div class="pad"><div class="hd"><h2>${esc(fmt(r.t,{dateStyle:'long'}))}</h2><button class="link" data-a="close">Close</button></div><p class="dim">From Visible. To change it, edit it there and update again.</p><div>${Object.entries(r.v).map(([k,v])=>`<div class="row"><span>${esc(k)}</span><b>${esc(v)}</b></div>`).join('')}</div>${r.notes?.length?`<pre>${esc(r.notes.join('\n'))}</pre>`:''}</div>`)},
 dash(){sheet(`<div class="pad"><div class="hd"><h2>Live Visible dashboard</h2><button class="link" data-a="close">Cancel</button></div><p>In Visible, create the private link meant for a clinician and paste it here. Treat it like a password.</p><label>Private link<input id="dash" type="url" inputmode="url" autocomplete="off" value="${esc(cfg().dash||'')}"></label><button class="go" data-a="dashSave">Save</button></div>`)},
 async dashSave(){const v=$('dash').value.trim();if(v&&!/^https:\/\/\S+$/i.test(v))return say('Paste the full link, starting with https://');await put({...cfg(),dash:v});close();draw();say(v?'Dashboard link saved':'Dashboard link removed')},
 tapSetup(){sheet(`<div class="pad"><div class="hd"><h2>Set up the Open buttons</h2><button class="link" data-a="close">Close</button></div><p>Visible, OneTouch and Lingo need no setup. For the others, do this once for each app in Apple\u2019s Shortcuts app:</p><ol style="margin:0;padding-left:22px"><li>Tap + to make a new shortcut.</li><li>Search for Open App, tap it, then tap the word App and choose the app.</li><li>Give the shortcut the exact name shown below.</li><li>Come back and turn it on here.</li></ol>${APPS.filter(a=>!DIRECT[a[0]]).map(([k,n])=>`<label class="ck"><input type="checkbox" data-tap="${k}" ${cfg().tap?.[k]?'checked':''}>Open ${n}</label>`).join('')}<details><summary>A direct link opens a website instead</summary><p style="margin-bottom:12px">Make a shortcut for that app too, then tick it here.</p>${APPS.filter(a=>DIRECT[a[0]]).map(([k,n])=>`<label class="ck" style="margin-bottom:10px"><input type="checkbox" data-via="${k}" ${cfg().viaShortcut?.[k]?'checked':''}>Open ${n}</label>`).join('')}</details>${demo?'<p class="dim">This takes effect in the Home Screen version.</p>':''}</div>`)},
 summary(){summary()},letter,backup,async copy(){await navigator.clipboard.writeText($('doc').textContent);say('Copied')},
 async share(){const f=deliver.f,ok=async()=>{if(deliver.bk){deliver.bk=false;await put({...cfg(),backup:Date.now()})}close();draw()};if(navigator.canShare?.({files:[f]})){try{await navigator.share({files:[f]})}catch(e){if(e.name==='AbortError')return;throw e}}else{const a=document.createElement('a');a.href=URL.createObjectURL(f);a.download=f.name;a.click()}await ok()},
 ics(d){const r=R.get(d.id),z=t=>new Date(t).toISOString().replace(/[-:]|\.\d+/g,''),x=s=>String(s||'').replace(/([\\;,])/g,'\\$1').replace(/\r?\n/g,'\\n');deliver.bk=false;deliver('appointment.ics',new Blob([['BEGIN:VCALENDAR','VERSION:2.0','PRODID:-//bodymind//EN','BEGIN:VEVENT','UID:'+r.id,'DTSTAMP:'+z(Date.now()),'DTSTART:'+z(r.t),'DTEND:'+z(r.t+36e5),'SUMMARY:'+x(r.what),'LOCATION:'+x(r.place),'END:VEVENT','END:VCALENDAR',''].join('\r\n')],{type:'text/calendar'}))},
 health(){sheet('<div class="pad"><h2>Bring in Apple Health data</h2><ol style="margin:0;padding-left:22px"><li>Open the Health app and tap your picture.</li><li>Choose Export All Health Data and save the file to On My iPhone in Files.</li><li>Come back here and choose that file.</li></ol><p class="dim">Reads the last 2 years. Importing again updates what is here without duplicates. Delete the export from Files afterward, because that copy is not locked.</p><button class="go" data-a="health2">Choose the file</button><button data-a="close">Cancel</button></div>')},
 async health2(){const f=await pick('.zip,.xml,application/zip,text/xml');if(!f)return;queue=null;sheet('<div class="pad"><h2>Reading your export</h2><p id="prog">Starting. Large exports can take several minutes.</p></div>');try{await healthLoad(f)}catch(e){close();throw e}},
 restore(){if(demo)return say('Restoring works in the Home Screen version.');sheet('<div class="pad"><h2>Restore a backup</h2><label>Passcode used for that backup<input id="r-p" type="password" autocomplete="off"></label><button class="go" data-a="restore2">Choose the backup file</button><button data-a="close">Cancel</button></div>')},
 async restore2(){const p=$('r-p').value,f=await pick('*/*');if(!f)return;const n=await restore(f,p);close();draw();say(`${n} entries restored`)},
 lock(){if(demo)return say('The passcode lock works in the Home Screen version.');return lock()},
 async erase(d,b){if(demo)return say('There is nothing saved to erase in the sample.');if(!b.dataset.sure){b.dataset.sure=1;b.textContent='Tap again to erase it all';return}await wipe()},
 demo(){startDemo()},async wipe(d,b){if(!b.dataset.sure){b.dataset.sure=1;b.textContent='Tap again to erase it all';return}await wipe()}};
const wipe=async()=>{idb.close();key=null;await rq(indexedDB.deleteDatabase('bodymind'));location.reload()};
document.addEventListener('click',async e=>{const b=e.target.closest('[data-a]');if(!b||b.disabled)return;try{await A[b.dataset.a](b.dataset,b)}catch(x){fail(x)}});
document.addEventListener('change',e=>{const i=e.target.id,v=e.target.value;if(i==='filter'){filter=v;draw()}if(i==='outcome'){outcome=v;draw()}if(i==='span'){span=+v;draw()}if(i==='goal'&&+v>0)put({...cfg(),goal:+v}).then(()=>say('Goal saved'),fail);if(i==='sum-n'||i==='sum-m')summary(+$('sum-n').value,$('sum-m').checked);if(i==='l-c')fill();if(i==='r-span'){span_=v;draw()}if(i==='r-date'&&v){anchor=+new Date(v+'T12:00');draw()}if(e.target.dataset.via)put({...cfg(),viaShortcut:{...cfg().viaShortcut,[e.target.dataset.via]:e.target.checked}}).then(draw,fail);if(e.target.dataset.tap)put({...cfg(),tap:{...cfg().tap,[e.target.dataset.tap]:e.target.checked}}).then(draw,fail);if(i==='vt'||i==='vn'){vt=$('vt').value;visTrend(+$('vn').value)}if(/^v-/.test(i)&&vis){const M=vis.M;if(i==='v-long')M.long=v==='1';else if(i==='v-order'){M.order=v;M.unsure=false}else M[i.slice(2)]=+v;visCheck()}});
document.addEventListener('input',e=>{if(/^l-/.test(e.target.id))fill()});

/* ---- lock screen ---- */
let fresh=true;
const gate=async()=>{await openDB();fresh=!await rq(st('meta').get('v'));const ios=/iPhone|iPad/.test(navigator.userAgent),inst=navigator.standalone||matchMedia('(display-mode: standalone)').matches;
 $('gate').hidden=false;$('gate').innerHTML='<div class="in">'+(fresh&&ios&&!inst?'<h1>Add this to your Home Screen first</h1><p style="margin-top:12px">Safari can clear data from ordinary web pages. The Home Screen version keeps its own storage.</p><ol style="padding-left:22px"><li>Tap the Share button in Safari.</li><li>Choose Add to Home Screen, then Add.</li><li>Open the new icon and set your passcode there.</li></ol><button data-a="demo">Look around with sample data</button>'
 :fresh?'<h1>Choose a passcode</h1><p style="margin-top:12px">It encrypts everything you enter. Nobody can reset it, so write it down somewhere safe. A few unrelated words are stronger than a short number.</p><form id="enter"><label>Passcode, at least 8 characters<input id="pw" type="password" minlength="8" required autocomplete="new-password"></label><label>Type it again<input id="pw2" type="password" required autocomplete="new-password"></label><button class="go">Start my log</button><button type="button" class="link" data-a="demo">Look around with sample data</button></form><p>Have a backup? Start a log, then restore it from Apps, under Tools.</p>'
 :'<h1>Your log is locked</h1><form id="enter"><label>Passcode<input id="pw" type="password" required autocomplete="current-password"></label><button class="go">Unlock</button></form><details style="margin-top:28px"><summary>Forgot your passcode?</summary><p style="margin:10px 0">It cannot be recovered. You can erase this log and start again.</p><button data-a="wipe">Erase this log</button></details>')+'<p id="gmsg" role="alert" style="margin-top:16px;font-weight:600"></p></div>'};
const gateFail=e=>{$('gmsg').textContent=e.message;const b=$('enter')?.querySelector('button');if(b)b.disabled=false};
const enter=async()=>{const pw=$('pw').value;$('enter').querySelector('button').disabled=true;$('gmsg').textContent='Opening';
 if(fresh){if(pw!==$('pw2').value)throw new Error('The two passcodes do not match.');const salt=crypto.getRandomValues(new Uint8Array(16)),k=await derive(pw,salt);await write('meta','v',{salt,check:await seal(k,'check',enc.encode('ok'))});key=k;navigator.storage?.persist?.().catch(()=>{})}
 else{const m=await rq(st('meta').get('v')),k=await derive(pw,m.salt);try{await unseal(k,'check',m.check)}catch{throw new Error('That passcode is not right.')}key=k}
 R=new Map();let bad=0;for(const id of await rq(st('recs').getAllKeys())){try{const r=JSON.parse(dec.decode(await unseal(key,id,await rq(st('recs').get(id)))));if(id==='drafts')drafts=r.d;else R.set(id,r)}catch{bad++}}
 show();if(bad)say(`${bad} damaged entries could not be opened`)};
const show=()=>{$('gate').hidden=true;$('gate').innerHTML='';$('main').hidden=$('nav').hidden=false;$('demo').hidden=!demo;draw()};
const lock=async()=>{saveDraft();await flush();close();cur=null;key=null;R=new Map();drafts={};pdf?.doc.destroy();pdf=null;$('main').innerHTML='';$('main').hidden=$('nav').hidden=true;await gate()};
let away=0;document.addEventListener('visibilitychange',()=>{if(demo||!key)return;if(document.hidden){away=Date.now();saveDraft();flush()}else if(away&&Date.now()-away>3*6e4)lock()});

/* ---- sample data ---- */
const startDemo=h=>{demo=true;R=new Map();let s=11;const rnd=()=>(s=(s*16807)%2147483647)/2147483647,mk=(type,t,o)=>{const r={id:uid(),type,t,...o};R.set(r.id,r)};
 if(h?.recs){h.recs.forEach(r=>R.set(r.id,r));tab=V[h.tab]?h.tab:'home';drafts=h.drafts||{}}else{
 const at=(i,H,M=0)=>{const d=new Date(addD(Date.now(),-i));d.setHours(H,M,0,0);return +d};let hi=0;
 for(let i=75;i>=0;i--){const per=i%28<5&&i>3,pre=i%28>=5&&i%28<10,st=Math.min(9,Math.round(1+rnd()*8)),dairy=rnd()<.3;const L=(t,h2,m,o)=>{const x=at(i,h2,m);if(x<Date.now())mk(t,x,o)};
  L('stress',9,20,{sev:st,what:st>6?'Work deadline and poor sleep':'A calmer day',body:st>6?'Tight shoulders':'',help:'Short walk'});
  if(rnd()<(st>6||hi?.42:.06)+(pre?.2:0))L('attack',13,10,{what:'Dizzy spell',sev:4+Math.round(rnd()*5),mins:20+Math.round(rnd()*60),tags:st>6?'stress':''});hi=st>6;
  if(i<14&&i>0){const m=[],p0=at(i,0);for(let q=0;q<288;q+=3){const h=q/12,bump=[8.7,13,19].reduce((a,c)=>a+Math.max(0,1-Math.abs(h-c-.6)/1.3)*(dairy?42:28),0);m.push([p0+q*3e5,Math.round(88+bump+rnd()*6)])}const V=m.map(x=>x[1]);R.set('hk-cgm-'+dk(p0),{id:'hk-cgm-'+dk(p0),type:'cgm',t:at(i,12),from:'Lingo',pts:m,avg:Math.round(V.reduce((a,b)=>a+b,0)/V.length),low:Math.min(...V),high:Math.max(...V),src:1});L('glucose',9,0,{val:112+Math.round(rnd()*20),status:'After meal'})}
  {const cr=st>7&&rnd()<.5,x=at(i,12);if(i>1)R.set('vis-'+dk(x),{id:'vis-'+dk(x),type:'visible',t:x,src:1,notes:[],v:{Fatigue:Math.min(3,Math.round(rnd()*2+(st>6?1:0))),'Brain fog':Math.round(rnd()*2+(cr?1:0)),Headache:Math.round(rnd()*(pre?3:1.4)),Crash:cr?1:0,'Physically active':Math.round(rnd()*3),Sleep:1+Math.round(rnd()*3),'Resting heart rate':66+Math.round(rnd()*12),'Heart rate variability':28+Math.round(rnd()*22)}})}
  if(per)L('flow',8,0,{status:i%28>2?'Medium':'Light'});
  L('water',10,0,{val:i?24+Math.round(rnd()*48):24});L('food',8,30,{what:dairy?'Yogurt and berries':'Oatmeal and banana',tags:dairy?'dairy':'oats'});
  L('dose',8,5,{what:'Sample med A',status:rnd()<.08?'Missed':'Taken'});if(i%3===0)L('bp',7,50,{sys:108+Math.round(rnd()*16),dia:68+Math.round(rnd()*12)});{const z=rnd();if(z<.7)L('bowel',9,0,{status:BR[z<.1?1:z<.2?5:3]})}}
 R.set('cfg',{...cfg(),vis:{at:at(2,18)},bal:{at:at(2,18)},hk:{at:at(2,18)},sync:{at:at(2,18)}});mk('medchange',at(30,9),{what:'Sample med A',status:'Dose raised'});mk('med',0,{what:'Sample med A',val:'10 mg',per:2});
 mk('care',0,{what:'Dr. Sample, cardiology',area:'p',role:'Cardiology',tel:'555-0100',status:'Requested'});mk('care',0,{what:'Sample therapist',area:'m',role:'Therapy',tel:'555-0101',status:'Not requested'});
 mk('appt',at(-3,14),{what:'Sample therapist',area:'m',role:'Therapy',ask:'Talk about sleep'});mk('appt',at(-6,10,30),{what:'Dr. Sample, cardiology',area:'p',role:'Follow-up'});mk('appt',at(-12,11),{what:'Sample psychiatrist',area:'m',role:'Psychiatry'})}
 show();hot()};
if(window.top!==window||location.hash==='#sample'){const h=window.claude?.hot;h?.ready?h.ready(startDemo):startDemo(h?.data)}
else{gate().catch(e=>{$('gate').hidden=false;$('gate').innerHTML='<div class="in"><h1>Storage is not available</h1><p>Private browsing may be on. Open this outside a private tab.</p></div>';console.error(e)});
 if('serviceWorker'in navigator&&document.querySelector('link[rel=manifest]')){const had=navigator.serviceWorker.controller;navigator.serviceWorker.addEventListener('controllerchange',()=>{if(!had)return;if(!key&&!$('pw')?.value)location.reload();else say('An update is ready. Close and reopen the app to get it.')});navigator.serviceWorker.register('sw.js').catch(()=>{})}}
}
