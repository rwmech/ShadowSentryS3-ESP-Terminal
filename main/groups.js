// Destination group editor, shared by the dashboard's Traffic tab
// (main/index.html) and the device page (main/device.html): one copy, served
// at GET /groups.js (main/admin/web_assets.c). Fork addition (lane groups),
// Robert Mech.
//
// A group names an internet service ("CrashPlan backup") by address or range,
// DNS name ending, or port, and can mark it expected (left out of the Traffic
// tab's "Worth a look"). The board keeps them (GET/POST /api/groups,
// main/detect/dest_group.h). Every value goes in with textContent.
//
//   ssGroups.load(force)   Promise of the /api/groups reply (null on error),
//                          cached for 10 s
//   ssGroups.chip(hit)     a <span> for a destination's "group" field
//                          ({id,name,expected,via,by}), click edits the group
//   ssGroups.open(opts)    the editor: {ip, port, proto, name, groupId,
//                          onSaved(reply)}; with groupId it edits that group,
//                          else it offers a new one prefilled from the
//                          destination (ip, port, proto, DNS name)
//   ssGroups.ruleText(r)   a rule in words
window.ssGroups=(function(){
  'use strict';
  function el(tag,cls,text){const x=document.createElement(tag);if(cls)x.className=cls;if(text!==undefined&&text!==null)x.textContent=String(text);return x;}
  const S=v=>v==null?'':String(v);
  const PROTO={6:'TCP',17:'UDP',0:'TCP or UDP'};
  const VIA={addr:'its address',name:'a DNS name a device looked up',port:'its port',rdns:'its reverse DNS name'};

  // Styles, once, scoped to sg- (both pages define the colour variables and .btn).
  const css=document.createElement('style');
  css.textContent=
    '.sg-chip{display:inline-block;margin:2px 6px 2px 0;padding:0 8px;border-radius:10px;font-size:12px;font-weight:700;cursor:pointer;'+
      'background:rgba(56,189,248,.12);color:#bae6fd;border:1px solid rgba(56,189,248,.35);vertical-align:middle;white-space:nowrap}'+
    '.sg-chip.sg-exp{background:rgba(0,210,160,.12);color:var(--g);border-color:rgba(0,210,160,.4)}'+
    '.sg-chip.sg-rdns{border-style:dashed}'+
    '.sg-name{display:inline-block;margin-left:6px;padding:0 7px;border-radius:6px;font-size:12px;cursor:pointer;background:transparent;'+
      'color:var(--muted);border:1px dashed rgba(203,213,225,.35);vertical-align:middle}'+
    '.sg-name:hover,.sg-chip:hover{filter:brightness(1.25)}'+
    '.sg-ov{position:fixed;inset:0;z-index:300;display:flex;align-items:center;justify-content:center;padding:20px;background:rgba(0,0,0,.62)}'+
    '.sg-m{width:min(620px,96vw);max-height:90vh;overflow-y:auto;background:var(--bg);border:1px solid var(--border-hi);border-radius:14px;'+
      'padding:18px 20px;display:flex;flex-direction:column;gap:10px;box-shadow:0 24px 60px rgba(0,0,0,.55)}'+
    '.sg-m h3{font-size:17px;margin:0}.sg-m .sg-ctx{color:var(--muted);font-size:13px;font-family:var(--mono);word-break:break-all}'+
    '.sg-m label{font-size:13px;color:var(--muted);display:flex;flex-direction:column;gap:4px}'+
    '.sg-m input[type=text],.sg-m input[type=number],.sg-m select{background:rgba(255,255,255,.04);color:var(--text);border:1px solid var(--border-hi);'+
      'border-radius:6px;padding:6px 8px;font:14px var(--font)}'+
    '.sg-m .sg-chk{flex-direction:row;align-items:flex-start;gap:8px;color:var(--text)}'+
    '.sg-m .sg-hint{font-size:12px;color:var(--muted)}.sg-m .sg-warn{font-size:13px;color:var(--amber)}.sg-m .sg-err{font-size:13px;color:var(--red)}'+
    '.sg-rule{display:flex;gap:6px;align-items:center;flex-wrap:wrap}.sg-rule input[type=text]{flex:1;min-width:150px}'+
    '.sg-rule input[type=number]{width:90px}.sg-x{background:transparent;border:1px solid var(--border-hi);color:var(--muted);border-radius:6px;cursor:pointer;padding:4px 9px}'+
    '.sg-sugg{display:flex;gap:6px;flex-wrap:wrap}.sg-sugg button{font-size:12px;padding:3px 9px;border-radius:12px;cursor:pointer;'+
      'background:rgba(0,210,160,.08);border:1px solid rgba(0,210,160,.3);color:var(--g)}'+
    '.sg-foot{display:flex;gap:8px;flex-wrap:wrap;margin-top:4px}.sg-foot .sg-del{margin-left:auto;border-color:rgba(248,113,113,.45);color:var(--red)}';
  document.head.appendChild(css);

  let cache=null,cacheAt=0;
  async function load(force){
    if(!force&&cache&&Date.now()-cacheAt<10000)return cache;
    try{const r=await fetch('/api/groups',{cache:'no-store'});if(!r.ok)return null;cache=await r.json();cacheAt=Date.now();return cache;}
    catch{return null;}
  }

  function ruleText(r){
    if(!r)return '';
    if(r.kind==='addr')return S(r.ip)+(+r.prefix===32?'':'/'+r.prefix);
    if(r.kind==='name')return 'names ending '+S(r.suffix);
    if(r.kind==='port')return (PROTO[+r.proto]||'port')+' '+r.port;
    return '';
  }

  function chip(hit,onSaved){
    if(!hit||!hit.id)return null;
    const c=el('span','sg-chip'+(hit.expected?' sg-exp':'')+(hit.via==='rdns'?' sg-rdns':''),S(hit.name)+(hit.expected?', expected':''));
    c.title='Group "'+S(hit.name)+'", matched by '+(VIA[hit.via]||'a rule')+(hit.by?' ('+S(hit.by)+')':'')+
      (hit.via==='rdns'?'. Reverse DNS is written by whoever owns the address, so it never makes traffic expected.':'')+'. Click to edit the group.';
    c.tabIndex=0;c.setAttribute('role','button');
    const go=e=>{e.stopPropagation();open({groupId:hit.id,onSaved});};
    c.onclick=go;c.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();go(e);}};
    return c;
  }

  // The registrable part of a DNS name, for a name rule: the last two labels,
  // or three under a short second-level label of a two-letter country code
  // (co.uk, com.au). A guess: the editor shows it for checking.
  function domainOf(name){
    const l=S(name).toLowerCase().replace(/\.$/,'').split('.').filter(Boolean);
    if(l.length<2)return '';
    const n=l.length>=3&&l[l.length-1].length===2&&l[l.length-2].length<=3?3:2;
    return l.slice(-n).join('.');
  }
  function slash24(ip){const p=S(ip).split('.');return p.length===4?p.slice(0,3).join('.')+'.0/24':'';}
  const ipNum=ip=>S(ip).split('.').reduce((a,b)=>a*256+(+b||0),0);
  // An address rule of rules covers ip.
  function covers(rules,ip){
    const x=ipNum(ip);
    return (rules||[]).some(r=>{if(r.kind!=='addr')return false;const p=+r.prefix,span=Math.pow(2,32-p),base=ipNum(r.ip);
      return x>=base&&x<base+span;});
  }

  function ruleRow(r){
    const row=el('div','sg-rule'),k=el('select'),v=el('input'),pr=el('select'),pn=el('input'),x=el('button','sg-x','Remove');
    for(const [val,txt] of [['addr','Address or range'],['name','DNS name ending'],['port','Port']]){const o=el('option','',txt);o.value=val;k.append(o);}
    for(const [val,txt] of [['6','TCP'],['17','UDP'],['0','TCP or UDP']]){const o=el('option','',txt);o.value=val;pr.append(o);}
    v.type='text';pn.type='number';pn.min=1;pn.max=65535;x.type='button';
    k.value=r.kind||'addr';
    if(r.kind==='port'){pr.value=S(+r.proto||0);pn.value=S(r.port||'');}
    else v.value=r.kind==='name'?S(r.suffix):S(r.ip)+(r.prefix&&+r.prefix!==32?'/'+r.prefix:'');
    const show=()=>{const port=k.value==='port';v.hidden=port;pr.hidden=!port;pn.hidden=!port;
      v.placeholder=k.value==='name'?'code42.com':'162.222.43.0/24';row._changed&&row._changed();};
    k.onchange=show;pr.onchange=()=>row._changed&&row._changed();
    x.onclick=()=>{const p=row.parentNode;row.remove();p&&p._changed&&p._changed();};
    row.append(k,v,pr,pn,x);show();
    row._get=()=>{
      if(k.value==='port'){const p=+pn.value;if(!(p>=1&&p<=65535))throw 'A port is 1 to 65535';return{kind:'port',proto:+pr.value,port:p};}
      const t=v.value.trim();
      if(k.value==='name'){if(!t)throw 'Enter a name ending, like code42.com';return{kind:'name',suffix:t};}
      const m=/^(\d{1,3}(?:\.\d{1,3}){3})(?:\/(\d{1,2}))?$/.exec(t);
      if(!m)throw 'An address is a.b.c.d, a range a.b.c.0/24';
      return{kind:'addr',ip:m[1],prefix:m[2]===undefined?32:+m[2]};
    };
    row._port=()=>k.value==='port'?(PROTO[+pr.value]||'port')+' '+pn.value:'';
    return row;
  }

  async function open(o){
    o=o||{};
    const data=await load(true);
    const groups=(data&&data.groups)||[];
    const ov=el('div','sg-ov'),m=el('div','sg-m');
    ov.append(m);
    const close=()=>{ov.remove();document.removeEventListener('keydown',esc);};
    const esc=e=>{if(e.key==='Escape')close();};
    document.addEventListener('keydown',esc);
    ov.onclick=e=>{if(e.target===ov)close();};

    const h=el('h3','',o.groupId?'Edit destination group':'Name this destination');
    const ctx=[o.ip,o.port?(PROTO[+o.proto]||'port')+' '+o.port:'',o.name].filter(Boolean).join(', ');
    m.append(h);
    if(ctx)m.append(el('div','sg-ctx',ctx));
    if(!data){m.append(el('div','sg-err','The board did not answer /api/groups: this firmware may have no destination groups.'));}
    else if(data.state==='loading'){m.append(el('div','sg-warn','The groups are still loading from the microSD card: try again in a minute.'));}
    else if(data.state==='no_card'){m.append(el('div','sg-warn','No microSD card: groups are kept until the next restart only.'));}
    else if(data.unsaved){m.append(el('div','sg-warn','The last change is not on the card yet (the card was busy or out): the board tries again every minute.'));}

    const pick=el('select'),pickL=el('label','','Group');
    {const n=el('option','','New group');n.value='';pick.append(n);
     for(const g of groups){const x=el('option','',S(g.name)+(g.expected?' (expected)':''));x.value=S(g.id);pick.append(x);}}
    pickL.append(pick);
    const name=el('input'),note=el('input'),nameL=el('label','','Name'),noteL=el('label','','Note (optional)');
    name.type='text';name.maxLength=32;name.placeholder='CrashPlan backup';note.type='text';note.maxLength=80;
    nameL.append(name);noteL.append(note);
    const expL=el('label','sg-chk'),exp=el('input');exp.type='checkbox';
    expL.append(exp,el('span','','Expected traffic: leave it out of the Traffic tab\'s "Worth a look" (big uploads, overnight, unusual ports)'));
    const rulesH=el('div','sg-hint','Rules: a destination joins the group when any rule matches. A DNS name ending also catches the service\'s new addresses as devices look them up.');
    const rules=el('div');rules.style.cssText='display:flex;flex-direction:column;gap:6px';
    const sugg=el('div','sg-sugg'),addB=el('button','sg-x','Add a rule');addB.type='button';
    const warn=el('div','sg-warn'),err=el('div','sg-err');
    const foot=el('div','sg-foot'),save=el('button','btn','Save'),cancel=el('button','btn','Cancel'),del=el('button','btn sg-del','Delete group');
    save.type=cancel.type=del.type='button';
    foot.append(save,cancel,del);
    m.append(pickL,nameL,noteL,expL,rulesH,rules,sugg,addB,warn,err,foot);

    const refresh=()=>{
      const ports=[...rules.children].map(r=>r._port()).filter(Boolean);
      warn.textContent=exp.checked&&ports.length?'A port rule marks every address on '+ports.join(', ')+' as expected, whoever owns it. An address or name rule is narrower.':'';
    };
    rules._changed=refresh;exp.onchange=refresh;
    const addRule=r=>{const row=ruleRow(r);row._changed=refresh;rules.append(row);refresh();return row;};
    addB.onclick=()=>addRule({kind:'addr'});

    // Suggestions from the destination this was opened on.
    const sg=[];
    if(o.ip){sg.push([S(o.ip),{kind:'addr',ip:o.ip,prefix:32}]);const r24=slash24(o.ip);if(r24)sg.push([r24,{kind:'addr',ip:r24.split('/')[0],prefix:24}]);}
    if(o.port&&(+o.proto===6||+o.proto===17))sg.push([(PROTO[+o.proto])+' '+o.port,{kind:'port',proto:+o.proto,port:+o.port}]);
    const dom=domainOf(o.name);
    if(dom)sg.push(['names ending '+dom,{kind:'name',suffix:dom}]);
    if(o.name&&S(o.name).toLowerCase()!==dom)sg.push(['names ending '+S(o.name),{kind:'name',suffix:S(o.name)}]);
    if(sg.length){sugg.append(el('span','sg-hint','Add:'));for(const [t,r] of sg){const b=el('button','','+ '+t);b.type='button';b.onclick=()=>addRule(r);sugg.append(b);}}

    const fill=g=>{
      rules.replaceChildren();
      name.value=g?S(g.name):'';note.value=g?S(g.note):'';exp.checked=!!(g&&g.expected);
      del.hidden=!g;
      for(const r of (g&&g.rules)||[])addRule(r);
      if(g&&+g.learned)rulesH.textContent='Rules: a destination joins the group when any rule matches. '+g.learned+' address'+(+g.learned===1?'':'es')+' learned from DNS names so far.';
      refresh();
    };
    // Opened on a destination: choosing a group adds the destination to it,
    // unless one of its address rules already covers it.
    pick.onchange=()=>{const g=groups.find(x=>String(x.id)===pick.value);fill(g||null);
      if(o.ip&&!(g&&covers(g.rules,o.ip)))addRule({kind:'addr',ip:o.ip,prefix:32});};
    if(o.groupId&&groups.some(g=>+g.id===+o.groupId)){pick.value=S(o.groupId);fill(groups.find(g=>+g.id===+o.groupId));}
    else{fill(null);if(o.ip)addRule({kind:'addr',ip:o.ip,prefix:32});}

    cancel.onclick=close;
    save.onclick=async()=>{
      err.textContent='';
      let body;
      try{
        if(!name.value.trim())throw 'Enter a name for the group';
        body={name:name.value.trim(),note:note.value.trim(),expected:exp.checked,rules:[...rules.children].map(r=>r._get())};
        if(!body.rules.length)throw 'Add at least one rule';
      }catch(e){err.textContent=S(e);return;}
      if(pick.value)body.id=+pick.value;
      save.disabled=true;save.textContent='Saving...';
      try{
        const r=await fetch('/api/groups',{method:'POST',headers:{'X-ShadowSentry':'1','Content-Type':'application/json'},body:JSON.stringify(body)});
        const j=await r.json().catch(()=>null);
        if(!r.ok){err.textContent=(j&&j.error)||('Not saved (HTTP '+r.status+')');return;}
        cache=j;cacheAt=Date.now();close();o.onSaved&&o.onSaved(j);
      }catch{err.textContent='Not saved: the board did not answer';}
      finally{save.disabled=false;save.textContent='Save';}
    };
    del.onclick=async()=>{
      const g=groups.find(x=>String(x.id)===pick.value);if(!g)return;
      if(!confirm('Delete the group "'+S(g.name)+'"? Its rules and learned addresses go; the traffic itself stays counted.'))return;
      try{
        const r=await fetch('/api/groups/remove',{method:'POST',headers:{'X-ShadowSentry':'1','Content-Type':'application/json'},body:JSON.stringify({id:+g.id})});
        const j=await r.json().catch(()=>null);
        if(!r.ok){err.textContent=(j&&j.error)||('Not deleted (HTTP '+r.status+')');return;}
        cache=j;cacheAt=Date.now();close();o.onSaved&&o.onSaved(j);
      }catch{err.textContent='Not deleted: the board did not answer';}
    };
    document.body.append(ov);
    name.focus();
  }

  // "Name this" button for a destination with no group.
  function nameButton(dest,onSaved){
    const b=el('button','sg-name','Name this');b.type='button';
    b.title='Name this destination: make or extend a destination group (address, range, port or DNS name)';
    b.onclick=e=>{e.stopPropagation();open(Object.assign({},dest,{onSaved}));};
    return b;
  }

  return {load,chip,open,ruleText,nameButton};
})();
