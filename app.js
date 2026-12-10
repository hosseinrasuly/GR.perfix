/* ip-core:start */
// گیریش: فارسی و عربی رقم‌لری 0–9 شکلینده اؤزگرت.
const norm = v => String(v).replace(/[۰-۹٠-٩]/g, c => String(c.charCodeAt(0) & 15)).replace(/٫/g,'.').replace(/\u2212/g,'-').trim();
const width = f => f === 4 ? 32 : 128;
const all = n => (1n << BigInt(n)) - 1n;
// BigInt، IPv6-نین ۱۲۸ بیتینی اَکسیک‌سیز ساخلییر.
const v4 = s => {
 const parts = s.split('.');
 if (parts.length !== 4 || parts.some(x => !/^(0|[1-9]\d{0,2})$/.test(x) || +x > 255)) throw Error('آدرس IPv4 معتبر نیست؛ هر بخش باید بین ۰ تا ۲۵۵ و بدون صفر ابتدایی باشد.');
 return parts.reduce((n,x) => (n << 8n) + BigInt(x), 0n);
};
function v6(s){
 const col = s.lastIndexOf(':');
 if (s.includes('.')) {
  if (col < 0) throw Error('آدرس IPv6 معتبر نیست.');
  // سونداکی IPv4 ایکی ۱۶ بیتلیک یئر توتور.
  const tail = v4(s.slice(col+1));
  s = s.slice(0,col+1) + (tail >> 16n).toString(16) + ':' + (tail & 65535n).toString(16);
 }
 const halves = s.split('::');
 const hex = part => part ? part.split(':') : [];
 if (halves.length > 2) throw Error('در IPv6 از «::» فقط یک بار می‌توان استفاده کرد.');
 let words = hex(halves[0]);
 if (halves.length === 2) {
  const second = hex(halves[1]), missing = 8-words.length-second.length;
  if (missing < 1) throw Error('آدرس IPv6 گروه‌های بیش از حد دارد.');
  words = [...words,...Array(missing).fill('0'),...second];
 }
 if (words.length !== 8 || words.some(x => !/^[a-f\d]{1,4}$/i.test(x))) throw Error('آدرس IPv6 معتبر نیست.');
 return words.reduce((n,x) => (n << 16n) + BigInt('0x'+x),0n);
}
// آدرسی اوخو، IPv4 یا IPv6 اولدوغونو تاپ.
function parseIP(value){
 const s = norm(value);
 if (!s) throw Error('آدرس IP را وارد کنید.');
 if (s.includes(':')) return {f:6,n:v6(s)};
 if (s.includes('.')) return {f:4,n:v4(s)};
 throw Error('یک آدرس معتبر IPv4 یا IPv6 وارد کنید.');
}
// عددی یئنه اوخونان آدرس شکلینده یاز.
function format(f,n,expand=false){
 if (f === 4) return [24n,16n,8n,0n].map(b => String((n >> b) & 255n)).join('.');
 const groups = Array.from({length:8},(_,i) => ((n >> BigInt(112-16*i)) & 65535n).toString(16));
 if (expand) return groups.map(x=>x.padStart(4,'0')).join(':');
 let best = 0, start = -1;
 for (let i=0;i<8;){
  if (groups[i] !== '0') {i++;continue;}
  let j=i+1; while(j<8 && groups[j]==='0') j++;
  if(j-i>best){start=i;best=j-i;}
  i=j;
 }
 return best<2 ? groups.join(':') : groups.slice(0,start).join(':')+'::'+groups.slice(start+best).join(':');
}
// پیشوندون اوزونلوغونو یوخلا.
function parseLen(raw,f){
 const val = norm(raw).replace(/^\/\s*/, '');
 const w = width(f);
 if (/^\d{1,3}$/.test(val) && +val <= w) return +val;
 if (f===4 && val.includes('.')) {
  const isWild = val.startsWith('~');
  const wild = isWild ? v4(val.slice(1).trim()) : all(32) ^ v4(val);
  if ((wild & (wild+1n)) !== 0n) throw Error('بیت‌های ماسک باید پیوسته باشند. برای وایلدکارد از «~» استفاده کنید.');
  return 32-(wild ? wild.toString(2).length : 0);
 }
 throw Error(`طول پیشوند باید عددی بین ۰ تا ${w.toLocaleString('fa-IR')} باشد.`);
}
function makeBlock(f,n,p){
 // وایلدکارددا آنجاق میزبان بیت‌لری ۱-دیر؛ AND و OR بلوکون سرحدلرینی تاپیر.
 const w=width(f), wild=all(w-p), mask=all(w)^wild, lo=n&mask;
 return {f,n,p,lo,hi:lo|wild,wild,mask,size:wild+1n};
}
// بلوکون آدرسینی و پیشوندونو اوخو.
function parseBlock(value,separate='',required=false){
 const parts=norm(value).split('/');
 if(parts.length>2 || (parts.length===2 && !parts[1].trim())) throw Error('بعد از «/» یک طول پیشوند معتبر بنویسید.');
 if(parts.length===2 && norm(separate)) throw Error('پیشوند را فقط در آدرس یا در فیلد ماسک وارد کنید، نه هر دو.');
 const {f,n}=parseIP(parts[0]);
 const raw=parts.length===2?parts[1].trim():norm(separate);
 if (!raw && required) throw Error('طول پیشوند شبکه را با «/» وارد کنید.');
 return makeBlock(f,n,raw?parseLen(raw,f):width(f));
}
const cidr = (f,n,p) => format(f,n)+'/'+p;
// ایشلنن آدرس آرالیغی؛ IPv4-ده /31 و /32 آیری قایدادادیر.
const usable = b => b.f===4 && b.p<=30 ? {lo:b.lo+1n,hi:b.hi-1n,count:b.size-2n} : {lo:b.lo,hi:b.hi,count:b.size};
function ptr(f,n){
 return f===4?format(f,n).split('.').reverse().join('.')+'.in-addr.arpa.':n.toString(16).padStart(32,'0').split('').reverse().join('.')+'.ip6.arpa.';
}
const TYPES = {
 4:[['0.0.0.0/32','نامشخص'],['255.255.255.255/32','برادکست محدود'],['0.0.0.0/8','این شبکه'],['10.0.0.0/8','خصوصی'],['100.64.0.0/10','اشتراکی (CGNAT)'],['127.0.0.0/8','بازگشت محلی (Loopback)'],['169.254.0.0/16','محلیِ پیوند'],['172.16.0.0/12','خصوصی'],['192.168.0.0/16','خصوصی'],['192.0.2.0/24','مستندسازی'],['198.51.100.0/24','مستندسازی'],['203.0.113.0/24','مستندسازی'],['198.18.0.0/15','آزمون کارایی'],['192.0.0.0/24','ویژهٔ پروتکل'],['192.88.99.0/24','ویژهٔ گذار (منسوخ)'],['224.0.0.0/4','چندپخشی'],['240.0.0.0/4','رزروشده']],
 6:[['::/128','نامشخص'],['::1/128','بازگشت محلی (Loopback)'],['::ffff:0:0/96','IPv4 نگاشت‌شده'],['64:ff9b::/96','پیشوند ترجمهٔ IPv4/IPv6'],['64:ff9b:1::/48','پیشوند محلیِ ترجمه'],['100::/64','بازهٔ دورریز (Discard)'],['2001:db8::/32','مستندسازی'],['3fff::/20','مستندسازی'],['2001:2::/48','آزمون کارایی'],['2002::/16','گذار 6to4'],['fc00::/7','محلی یکتا (ULA)'],['fe80::/10','محلیِ پیوند'],['ff00::/8','چندپخشی'],['2000::/3','تک‌پخشی جهانی (Global Unicast)']]
};
for(const f of [4,6]) TYPES[f]=TYPES[f].map(([text,label])=>[parseBlock(text),label]);
const classify = (f,n) => TYPES[f].find(([b])=>n>=b.lo && n<=b.hi)?.[1] || (f===4?'خارج از بازه‌های ویژهٔ بالا':'خارج از بازه‌های متداول');
// اَسکی کلاس ایلک بیت‌لردن بلّی اولور؛ اؤزل آرالیق آیری یوخلانیر.
const CLASS_RULES=[
 {name:'A',first:0,last:127,tag:'0',p:8},
 {name:'B',first:128,last:191,tag:'10',p:16},
 {name:'C',first:192,last:223,tag:'110',p:24},
 {name:'D',first:224,last:239,tag:'1110',p:null},
 {name:'E',first:240,last:255,tag:'1111',p:null}
];
function analyzeClass(raw){
 const input=norm(raw);
 const b=parseBlock(input);
 if(b.f!==4) throw Error('کلاس‌های A تا E فقط برای IPv4 تعریف شده‌اند. برای IPv6 از «محاسبهٔ شبکه» استفاده کنید.');
 const octet=Number(b.n>>24n), rule=CLASS_RULES.find(r=>octet<=r.last);
 // ۰ و ۱۲۷، A الگویوندا اولسا دا، عادی A شبکه‌سی دئییل.
 const exception=octet===0?'اکتت ۰: کاربرد ویژهٔ «این شبکه»':octet===127?'اکتت ۱۲۷: بازگشت محلی (Loopback)':'';
 return {n:b.n,octet,rule,exception,historical:!exception&&rule.p!==null?makeBlock(4,b.n,rule.p):null,explicit:input.includes('/')?b:null};
}
// اونلوق، هگز، ایکیلیک یا آدرس گیریشینی عدد ائله.
function fromValue(raw,f){
 const s=norm(raw);
 if (!s) throw Error('آدرس یا مقدار عددی را وارد کنید.');
 if(f===4 && /^[01]{8}(?:\.[01]{8}){3}$/.test(s)) return BigInt('0b'+s.replace(/\./g,''));
 if(f===6 && /^[01]{16}(?:\s+[01]{16}){7}$/.test(s)) return BigInt('0b'+s.replace(/\s+/g,''));
 if(s.includes('.') || s.includes(':')){
  const ip=parseIP(s);
  if(ip.f!==f) throw Error('نسخهٔ آدرس با نسخهٔ انتخاب‌شده یکی نیست.');
  return ip.n;
 }
 if(!/^(?:0x[\da-f]+|0b[01]+|\d+)$/i.test(s)) throw Error('آدرس، عدد ده‌دهی یا مقدار باینری/هگز معتبر وارد کنید.');
 const n=BigInt(s);
 if(n>all(width(f))) throw Error('عدد از ظرفیت آدرس انتخاب‌شده بزرگ‌تر است.');
 return n;
}
const bits = n => n===0n?0:n.toString(2).length;
// برابر یا ایسته‌یه گؤره زیرشبکه بؤلگوسو.
function splitPlan(b,mode,raw){
 const s=norm(raw), w=width(b.f);
 if (mode==='prefix'){
  if(!/^\d{1,3}$/.test(s) || +s<b.p || +s>w) throw Error(`پیشوند جدید باید عددی بین ${b.p.toLocaleString('fa-IR')} و ${w.toLocaleString('fa-IR')} باشد.`);
  return {b,p:+s,total:1n << BigInt(+s-b.p)};
 }
 if(mode==='count'){
  if(!/^\d{1,39}$/.test(s) || BigInt(s)<1n || BigInt(s)>b.size) throw Error('تعداد زیرشبکه باید مثبت و حداکثر برابر تعداد آدرس‌های بلوک پایه باشد.');
  const extra=bits(BigInt(s)-1n);
  return {b,p:b.p+extra,total:1n<<BigInt(extra)};
 }
 if(b.f!==4) throw Error('این حالت VLSM فقط برای IPv4 و بر اساس تعداد میزبان‌هاست.');
 const lines=s.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
 if(!lines.length || lines.length>64) throw Error('بین ۱ تا ۶۴ درخواست میزبان وارد کنید.');
 // VLSM: بؤیوک بلوکلاری اؤنجه یئرلشدیر کی، سرحدلر دوز گلسین.
 const list=lines.map((line,i)=>{
  const colon=line.lastIndexOf(':'), amount=norm(line.slice(colon+1)), name=colon<0?'زیرشبکهٔ '+(i+1).toLocaleString('fa-IR'):line.slice(0,colon).trim();
  if(!name || name.length>64 || !/^\d{1,10}$/.test(amount) || BigInt(amount)<1n || BigInt(amount)>all(32)-1n) throw Error(`درخواست شمارهٔ ${(i+1).toLocaleString('fa-IR')} معتبر نیست.`);
  const need=BigInt(amount), host=bits(need+1n);
  return {name,need,host};
 }).sort((a,z)=>z.host-a.host);
 let cursor=b.lo;
 const rows=list.map(row=>{
  const sub=makeBlock(4,cursor,32-row.host);
  if(sub.hi>b.hi) throw Error('بلوک پایه برای این تعداد میزبان کافی نیست.');
  cursor=sub.hi+1n;
  return {...row,sub};
 });
 return {b,rows,total:BigInt(rows.length),remaining:b.hi+1n-cursor};
}
// آرالیقلاری بیرلشدیر، CIDR بلوکلارینا چئویر.
function summarize(raw){
 const lines=norm(raw).split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
 if(!lines.length || lines.length>100) throw Error('بین ۱ تا ۱۰۰ سطر آدرس، CIDR یا بازه وارد کنید.');
 const groups={4:[],6:[]};
 for(const [i,line] of lines.entries()){
  try{
   let b;
   if(/[-–—]/.test(line)){
    const pair=line.split(/[-–—]/);
    if(pair.length!==2) throw Error('بازه باید یک آدرس ابتدا و یک آدرس انتها داشته باشد.');
    const a=parseIP(pair[0]), z=parseIP(pair[1]);
    if(a.f!==z.f || a.n>z.n) throw Error('نسخهٔ دو آدرس باید یکی باشد و آدرس شروع نباید از پایان بزرگ‌تر باشد.');
    b={f:a.f,lo:a.n,hi:z.n};
   }else b=parseBlock(line);
   groups[b.f].push({lo:b.lo,hi:b.hi});
  }catch(e){throw Error(`سطر ${(i+1).toLocaleString('fa-IR')}: ${e.message}`);}
 }
 const results=[];
 for(const f of [4,6]){
  const sorted=groups[f].sort((a,b)=>a.lo<b.lo?-1:a.lo>b.lo?1:0), merged=[];
  if(!sorted.length) continue;
  for(const item of sorted){
   const prev=merged[merged.length-1];
   if(!prev || item.lo>prev.hi+1n) merged.push(item);
   else if(item.hi>prev.hi) prev.hi=item.hi;
  }
  const w=width(f), list=[];
  let total=0n;
  let firstStep;
  for(const range of merged){
   total+=range.hi-range.lo+1n;
   // هر دفعه یئری دوز گلن و سرحددن کئچمه‌ین اَن بؤیوک بلوکو گؤتور.
   for(let cursor=range.lo;cursor<=range.hi;){
    const aligned=cursor===0n?w:bits((cursor & -cursor))-1;
    const fit=bits(range.hi-cursor+1n)-1, host=Math.min(aligned,fit);
    const block=cidr(f,cursor,w-host);
    firstStep??={lo:cursor,hi:range.hi,aligned,fit,host,block};
    list.push(block);
    cursor+=1n<<BigInt(host);
   }
  }
  const first=merged[0].lo,last=merged.at(-1).hi, cover=makeBlock(f,first,w-bits(first^last));
  results.push({f,list,total,cover,firstStep,inputCount:groups[f].length,mergedCount:merged.length});
 }
 return results;
}
// تک‌رابطلی IPv4 ده یالنیز ایلک آددیمی تاپ؛ هئچ بیر بسته گؤندرمه.
const routeUnicast = n => {const first=n>>24n;return first>0n && first!==127n && first<224n;};
const routeContains = (b,n) => (n&b.mask)===b.lo;
const routeEdge = (b,n) => b.p<=30 && (n===b.lo || n===b.hi);
function routeBlock(raw){
 const input=norm(raw);
 if(!/^[\d.]+\s*\/\s*\d{1,2}$/.test(input)) throw Error('آدرس و طول پیشوند را با قالب IPv4/CIDR بنویسید.');
 return parseBlock(input,'',true);
}
function routeHost(raw){
 const n=v4(norm(raw));
 if(!routeUnicast(n)) throw Error('یک آدرس IPv4 تک‌پخشی قابل‌استفاده در این مدل وارد کنید.');
 return n;
}
function routeField(label,parse){
 try{return parse();}catch(e){throw Error(`${label}: ${e.message}`);}
}
function planRoute(source,destination,gateway,staticInput){
 const link=routeField('آدرس دستگاه',()=>{
  const b=routeBlock(source);
  if(!routeUnicast(b.n)||routeEdge(b,b.n)) throw Error('آدرس دستگاه باید یک آدرس میزبان قابل‌استفاده باشد.');
  return b;
 });
 const dest=routeField('مقصد',()=>{
  const n=routeHost(destination);
  if(routeEdge(link,n)) throw Error('آدرس شبکه یا برادکستِ همین رابط، مقصد تک‌پخشی این تمرین نیست.');
  return n;
 });
 const nextHop=raw=>{
  const n=routeHost(raw);
  if(n===link.n || !routeContains(link,n) || routeEdge(link,n)) throw Error('گام بعدی باید یک آدرس میزبان دیگر در زیرشبکهٔ همین رابط باشد.');
  return n;
 };
 const routes=[{block:link,kind:'direct',hop:null}];
 if(norm(gateway)) routes.push({block:makeBlock(4,0n,0),kind:'default',hop:routeField('دروازهٔ پیش‌فرض',()=>nextHop(gateway))});
 const seen=new Set();
 staticInput.split(/\r\n?|\n/).forEach((line,i)=>{
  const s=norm(line);
  if(!s) return;
  const entry=routeField(`مسیر ایستا، خط ${i+1}` ,()=>{
   const parts=s.split(/\s+/);
   if(parts.length!==2) throw Error('در هر خط یک CIDR و سپس IP گام بعدی بنویسید.');
   const block=routeBlock(parts[0]);
   if(block.p===0) throw Error('مسیر /0 را در فیلد دروازهٔ پیش‌فرض تعریف کنید.');
   const name=cidr(4,block.lo,block.p);
   if(block.n!==block.lo) throw Error(`آدرس آغاز بلوک را بنویسید: ${name}`);
   if(seen.has(name)) throw Error('این پیشوند ایستا تکراری است.');
   seen.add(name);
   return {block,kind:'static',hop:nextHop(parts[1])};
  });
  routes.push(entry);
 });
 // اوزون پیشوند اوّل گلیر؛ برابر اولسا، بو مدلده مستقیم اؤنده‌دیر.
 routes.sort((a,b)=>b.block.p-a.block.p || Number(b.kind==='direct')-Number(a.kind==='direct'));
 for(const r of routes) r.matches=routeContains(r.block,dest);
 const own=dest===link.n;
 return {link,dest,routes,own,winner:own?null:routes.find(r=>r.matches)??null};
}
/* ip-core:end */
// گؤستریش: عنصرلر، آدرس یازیسی و نتیجه قالب‌لاری.
const $ = id => document.getElementById(id);
const val = id => $(id).value;
const fa = n => n.toLocaleString('fa-IR');
const esc = s => String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const icon = id => `<svg class="icon" aria-hidden="true"><use href="#i-${id}"/></svg>`;
const mono = t => `<bdi class="mono" dir="ltr">${esc(t)}</bdi>`;
const row = (label,value,type='mono') => `<div class="kv${type==='long'?' long':''}"><dt>${esc(label)}</dt><dd>${type==='text'?esc(value):mono(value)}</dd></div>`;
const rows = items => `<dl class="line-list">${items.map(x=>row(...x)).join('')}</dl>`;
const stat = (label,value,isMono=false) => `<div class="stat"><small>${esc(label)}</small><strong>${isMono?mono(value):esc(value)}</strong></div>`;
const note = message => `<p class="result-note">${esc(message)}</p>`;
// کپی اوچون نتیجه متنی‌نی ساخلا.
const copyStore = new Map();
let copyId=0;
function clearCopy(namespace){for(const [key,obj] of copyStore) if(obj.namespace===namespace) copyStore.delete(key);}
function copyBtn(namespace,text,label='کپی نتیجه',compact=false){
 const key=++copyId;copyStore.set(key,{namespace,text});
 return `<button type="button" class="btn" data-copy="${key}" aria-label="${esc(label)}">${icon('copy')}${compact?'':esc(label)}</button>`;
}
const header = (title,action='') => `<div class="result-head"><h2>${esc(title)}</h2>${action}</div>`;
const copyRows = items => items.map(([label,value])=>`${label}: ${value}`).join('\n');
const binary = (f,n) => n.toString(2).padStart(width(f),'0').match(f===4?/.{8}/g:/.{16}/g).join(f===4?'.':' ');
// اؤیره‌دن کنسول: حسابین آددیم‌لارینی گؤستر.
function terminal(steps=[],state='DONE',message='پس از اجرا، مراحل محاسبه و فرمول‌ها اینجا ظاهر می‌شوند.',title='کنسول محاسبه',offset=0){
 return `<section class="terminal"><div class="terminal-bar"><h3>${icon('code')}${esc(title)}</h3><span class="terminal-state" aria-hidden="true">&gt; ${state}</span></div>${steps.length?`<ol class="terminal-log" start="${offset+1}" style="--trace-offset:${offset}">${steps.map(({title,op,supplement,wide})=>`<li><div><strong>${esc(title)}</strong>${op?wide?`<div class="term-scroll" tabindex="0" role="group" aria-label="نمایش بیتی؛ پیمایش افقی"><code class="bit-trace" dir="ltr">${esc(op)}</code></div>`:`<code dir="ltr">${esc(op)}</code>`:''}${supplement?`<small>${esc(supplement)}</small>`:''}</div></li>`).join('')}</ol>`:`<p class="terminal-idle">${esc(message)}</p>`}</section>`;
}
const step=(title,op,supplement='',wide=false)=>({title,op,supplement,wide});
function calcTrace(b){
 const {f,n,p,lo,hi,mask,wild,size}=b,w=width(f),u=usable(b),host=w-p;
 return [step('تعداد بیت‌های میزبان = طول آدرس منهای پیشوند',`${w} − ${p} = ${host} host bits`),
  step('ماسک را با بیت‌های ۱ برای پیشوند می‌سازیم',`MASK ${binary(f,mask)}\nWILD ${binary(f,wild)}`,'وایلدکارد وارون ماسک است.',f===6),
  step('آدرس و ماسک را AND می‌کنیم تا شبکه به‌دست آید',`IP   ${binary(f,n)}\nMASK ${binary(f,mask)}\nNET  ${binary(f,lo)}`,`CIDR: ${cidr(f,lo,p)}`,f===6),
  step('شبکه را با وایلدکارد OR می‌کنیم تا انتهای بلوک به‌دست آید',`${format(f,lo)} OR ${format(f,wild)}\n= ${format(f,hi)}`,f===4&&p<=30?'انتهای بلوک آدرس برادکست است.':f===6?'در IPv6 این مقدار برادکست نیست.':''),
  step('آدرس‌های بلوک را می‌شماریم',`2^${host} = ${size}`),
  ...(f===4?[step('حساب میزبان‌های قابل استفاده',p<=30?`${size} − 2 = ${u.count}`:`${size} = ${u.count}`,p<=30?'آدرس شبکه و برادکست از شمارش کم می‌شوند.':p===31?'برای پیوند نقطه‌به‌نقطه، هر دو آدرس شمرده می‌شوند.':'این پیشوند فقط یک آدرس دارد.')]:[])];
}
function splitTrace({b,p,total,rows:list,remaining,page,requested}){
 const w=width(b.f),idx=page*PAGE;
 if(list) return [step('به هر تقاضا دو آدرس رزرو اضافه می‌کنیم، سپس به توان مناسب ۲ می‌رسیم','block size = 2^ceil(log2(hosts + 2))','بلوک‌ها از بزرگ به کوچک و بدون فاصله از ابتدای شبکه چیده می‌شوند.'),
  ...list.slice(Number(idx),Number(idx+PAGE)).map(({name,need,host,sub})=>step(name,`${need} + 2 = ${need+2n} → 2^${host} = ${sub.size}\n${w} − ${host} = ${sub.p} prefix bits\n${cidr(4,sub.lo,sub.p)} → ${format(4,sub.hi)}`)),
  step('حساب آدرس‌های باقی‌مانده',`${b.size} − ${b.size-remaining} = ${remaining}`)];
 const extra=p-b.p, host=w-p, blockSize=1n<<BigInt(host);
 return [requested?step('تعداد را به کمترین توان کافیِ ۲ می‌رسانیم',`ceil(log2(${requested})) = ${extra} → /${p}`):step('تعداد بیت‌های اضافه‌شده به پیشوند',`${p} − ${b.p} = ${extra}`),
  step('تعداد زیرشبکه‌های هم‌اندازه',`2^${extra} = ${total}`),
  step('اندازهٔ هر زیرشبکه',`2^(${w} − ${p}) = 2^${host} = ${blockSize}`),
  step('محاسبهٔ آدرس اولین ردیف این صفحه',`base + ${idx} × ${blockSize}\n= ${cidr(b.f,b.lo+idx*blockSize,p)}`,'شمارهٔ زیرشبکه در این فرمول از صفر شروع می‌شود.')];
}
function summaryTrace(result){
 return result.flatMap(({f,firstStep:s,inputCount,mergedCount,list,total,cover})=>[
  step(`IPv${f} · مرتب‌سازی و یکی‌کردن بازه‌های همپوشان یا مجاور`,`${inputCount} input → ${mergedCount} merged`),
  step('انتخاب اولین CIDR از ابتدای بازه',`${format(f,s.lo)} – ${format(f,s.hi)}\nmin(${s.aligned}, ${s.fit}) = ${s.host} → ${s.block}`,'حد اول تعداد بیت‌های میزبان مجاز از نظر هم‌ترازی است؛ حد دوم از آدرس‌های باقی‌مانده به‌دست می‌آید. این گام تا پایان بازه‌ها تکرار می‌شود.'),
  step('شمارش خروجی دقیق و مقایسه با بلوک پوشاننده',`${list.length} CIDR / ${total} IP\n${cover.size} − ${total} = ${cover.size-total} extra IP`)]);
}
function infoRows(f,n){
 const list=[['فرمت استاندارد',format(f,n)]];
 if(f===6) list.push(['فرمت کامل',format(f,n,true),'long']);
 list.push(['ده‌دهی',n.toString(),'long'],['هگزادسیمال','0x'+n.toString(16).padStart(width(f)/4,'0'),'long'], ['باینری',binary(f,n),'long'],['نوع آدرس',classify(f,n),'text'],['نام معکوس DNS (PTR)',ptr(f,n),'long']);
 if(f===4) list.push(['نمایش IPv4-mapped در IPv6','::ffff:'+format(f,n)]);
 if(f===6 && (n>>32n)===65535n) list.push(['آدرس IPv4 نگاشت‌شده',format(4,n&all(32))]);
 return list;
}
// شبکه و اَسکی کلاس حسابینین نتیجه‌لری.
function renderCalc(b){
 const {f,n,p,lo,hi,mask,wild,size}=b,u=usable(b),addr=format(f,n),nw=cidr(f,lo,p);
 const details=[['آدرس ورودی',addr],['نسخه',`IPv${f}`],['طول پیشوند','/'+p],['نوع آدرس ورودی',classify(f,n),'text']];
 if(f===4) details.push(['ماسک زیرشبکه',format(4,mask)],['ماسک وایلدکارد',format(4,wild)],['آدرس برادکست',p<=30?format(4,hi):'ندارد',p<=30?'mono':'text']);
 details.push(f===4?['اولین میزبان',format(f,u.lo)]:['ابتدای بازه',format(f,lo)],f===4?['آخرین میزبان',format(f,u.hi)]:['انتهای بازه',format(f,hi)]);
 if(f===6) details.push(['نمایش کامل IP',format(f,n,true),'long']);
 details.push(['نام معکوس DNS (PTR)',ptr(f,n),'long'],['باینری آدرس',binary(f,n),'long']);
 const hint=f===6?'IPv6 برادکست ندارد؛ شمارش شامل تمام آدرس‌های بلوک است.':p===31?'در ‎/۳۱ هر دو آدرس برای پیوند نقطه‌به‌نقطه قابل استفاده‌اند.':p===32?'پیشوند ‎/۳۲ نشان‌دهندهٔ یک آدرس تکی است.':'تعداد میزبان‌ها بدون آدرس شبکه و برادکست محاسبه شده است.';
 clearCopy('calc');
 const summary=[['شبکه',nw],['کل آدرس‌ها',size.toString()],...(f===4?[['تعداد میزبان‌ها',u.count.toString()]]:[])];
 $('calc-out').innerHTML=header('نتیجهٔ شبکه',copyBtn('calc',copyRows([...summary,...details])))+`<div class="stat-grid">${stat('بلوک شبکه',nw,true)}${stat('کل آدرس‌ها',fa(size))}${f===4?stat('میزبان قابل استفاده',fa(u.count)):''}</div>`+terminal(calcTrace(b))+rows(details)+note(hint);
}
function renderClasses({n,octet,rule,exception,historical,explicit}){
 const label=`کلاس ${rule.name}${exception?' (الگوی بیتی)':''}`;
 const details=[['آدرس ورودی',format(4,n)],['کلاس تاریخی',label,'text'],['اکتت اول',fa(octet),'text'],['الگوی بیت‌های آغازین',rule.tag],['بازهٔ اکتت اول در الگو',`${rule.first} – ${rule.last}`],['نوع آدرس ورودی',classify(4,n),'text']];
 const steps=[step('کلاس را از بیت‌های آغازین اکتت اول می‌خوانیم',`${octet} = ${octet.toString(2).padStart(8,'0')} → ${rule.tag}… → ${rule.name}`,exception)];
 let comparison='';
 if(historical){
  const b=historical,u=usable(b);
  details.push(['بلوک تاریخی',cidr(4,b.lo,b.p)],['ماسک تاریخی',format(4,b.mask)],['برادکست تاریخی',format(4,b.hi)],['بازهٔ میزبان تاریخی',`${format(4,u.lo)} – ${format(4,u.hi)}`],['کل آدرس‌های تاریخی',fa(b.size),'text'],['ظرفیت نظری میزبان',fa(u.count),'text']);
  steps.push(...calcTrace(b));
 }else{
  const why=exception||(rule.name==='D'?'الگوی D برای چندپخشی است.':'بازهٔ الگوی E رزروشده یا دارای کاربرد ویژه است.');
  details.push(['ماسک پیش‌فرض شبکهٔ عادی','ندارد','text']);
  steps.push(step('برای این آدرس بلوک تاریخیِ شبکهٔ عادی نمی‌سازیم','',why));
 }
 if(explicit){
  const b=explicit,block=cidr(4,b.lo,b.p);
  details.push(['بلوک CIDR ورودی',block],['ماسک CIDR ورودی',format(4,b.mask)],['بازهٔ CIDR ورودی',`${format(4,b.lo)} – ${format(4,b.hi)}`],['کل آدرس‌های CIDR',fa(b.size),'text']);
  steps.push(step('CIDR ورودی را جداگانه از روی پیشوند می‌سازیم',`${format(4,n)} AND ${format(4,b.mask)} → ${block}\n2^(32 − ${b.p}) = ${b.size}`));
  if(historical){
   const delta=b.p-historical.p;
   comparison=delta>0?`بلوک تاریخی به ${fa(1n<<BigInt(delta))} زیرشبکهٔ هم‌اندازه با پیشوند ‎/${fa(b.p)} تقسیم می‌شود؛ بلوک ورودی یکی از آن‌هاست.`:delta<0?'بلوک CIDR ورودی از بلوک تاریخی بزرگ‌تر است و آن را در بر می‌گیرد.':'بلوک CIDR ورودی و بلوک تاریخی یکسان‌اند.';
  }
 }
 clearCopy('classes');
 const copied=comparison?[...details,['مقایسه',comparison]]:details;
 $('classes-out').innerHTML=header('نتیجهٔ کلاس IPv4',copyBtn('classes',copyRows(copied)))+`<div class="stat-grid">${stat('الگوی تاریخی',label)}${historical?stat('بلوک تاریخی',cidr(4,historical.lo,historical.p),true):''}${explicit?stat('بلوک CIDR ورودی',cidr(4,explicit.lo,explicit.p),true):''}</div>`+terminal(steps)+rows(details)+(comparison?note(comparison):'')+note('در شبکه‌های امروزی، پیشوند CIDR محدوده را تعیین می‌کند. ظرفیت تاریخی نظری است و کاربردهای ویژهٔ آدرس‌ها را تغییر نمی‌دهد.');
}
// اوزون لیستدن آنجاق بو صفحه‌نی گؤستر.
const PAGE=10n;
let splitState=null,summaryState=null;
function pager(page,total,scope){
 if(total<=1n) return '';
 return `<div class="pager"><button type="button" class="btn" data-page="${scope}:prev" ${page===0n?'disabled':''}>قبلی</button><span>صفحهٔ ${fa(page+1n)} از ${fa(total)}</span><button type="button" class="btn" data-page="${scope}:next" ${page+1n>=total?'disabled':''}>بعدی</button></div>`;
}
function renderSplit(){
 clearCopy('split');
 const {b,p,total,rows:list,remaining,page}=splitState;
 const count=(total+PAGE-1n)/PAGE, items=[];
 for(let i=page*PAGE;i<total && i<(page+1n)*PAGE;i++){
  const entry=list?list[Number(i)]:null;
  const sub=entry?entry.sub:makeBlock(b.f,b.lo+i*(1n<<BigInt(width(b.f)-p)),p);
  const addr=cidr(b.f,sub.lo,sub.p), u=usable(sub), range=format(b.f,u.lo)+' – '+format(b.f,u.hi);
  items.push({addr,range,entry,count:u.count});
 }
 const pageText=items.map(o=>[o.entry?.name,o.addr,o.range].filter(Boolean).join('\t')).join('\n');
 $('split-out').innerHTML=header('زیرشبکه‌ها',copyBtn('split',pageText,total>PAGE?'کپی این صفحه':'کپی نتیجه'))+terminal(splitTrace(splitState))+
  `<div class="stat-grid">${stat('شبکهٔ پایه',cidr(b.f,b.lo,b.p),true)}${stat('تعداد زیرشبکه',fa(total))}${list?stat('آدرس باقی‌مانده',fa(remaining)):stat('آدرس در هر زیرشبکه',fa(1n<<BigInt(width(b.f)-p)))}</div>`+
  `<div class="outlist">${items.map(o=>`<div class="out-item"><div>${o.entry?`<span>${esc(o.entry.name)} · درخواست ${fa(o.entry.need)}، ظرفیت ${fa(o.count)}</span>`:''}<strong>${mono(o.addr)}</strong><span>${mono(o.range)}</span></div>${copyBtn('split',o.addr,'کپی زیرشبکهٔ '+o.addr,true)}</div>`).join('')}</div>`+
  pager(page,count,'split')+note(b.f===4?'بازهٔ هر ردیف، بازهٔ میزبان‌هاست؛ در ‎/۳۱ هر دو آدرس لحاظ می‌شوند.':'بازهٔ هر ردیف شامل تمام آدرس‌های زیرشبکه است.');
}
function renderSummary(){
 clearCopy('tools');
 const {result,list,page}=summaryState;
 const content=list.join('\n');
 $('tools-out').innerHTML=header('CIDRهای ادغام‌شده',copyBtn('tools',content,'کپی همهٔ CIDRها'))+terminal(summaryTrace(result))+
  result.map(r=>`<div class="stat-grid">${stat('تعداد بلوک‌های IPv'+r.f,fa(r.list.length))}${stat('آدرس یکتای IPv'+r.f,fa(r.total))}</div>`+rows([['کوچک‌ترین بلوک پوشانندهٔ IPv'+r.f,cidr(r.f,r.cover.lo,r.cover.p)],['آدرس اضافه در بلوک پوشاننده',fa(r.cover.size-r.total),'text']])).join('')+
  `<div class="outlist">${list.slice(Number(page*PAGE),Number((page+1n)*PAGE)).map(s=>`<div class="out-item"><div><strong>${mono(s)}</strong></div>${copyBtn('tools',s,'کپی '+s,true)}</div>`).join('')}</div>`+
  pager(page,(BigInt(list.length)+PAGE-1n)/PAGE,'summary')+note('فهرست اصلی دقیق است؛ بلوک پوشاننده ممکن است آدرس‌های خارج از ورودی را هم دربر بگیرد.');
}
// مسیرین آددیم‌لارینی و جدوله دوشن سطرلری گؤستر.
const routeNames={direct:'مستقیم',static:'ایستا',default:'پیش‌فرض'};
function renderRoute({link,dest,routes,own,winner}){
 clearCopy('route');
 const net=r=>cidr(4,r.block.lo,r.block.p);
 const address=format(4,dest);
 const target=winner?format(4,winner.hop??dest):null;
 const matching=routes.filter(r=>r.matches);
 const tie=winner?.kind==='direct' && matching.some(r=>r.kind==='static' && r.block.p===winner.block.p);
 const decision=own?'تحویل به خود دستگاه':!winner?'مسیر منطبق پیدا نشد':winner.kind==='direct'?'ارسال مستقیم به مقصد':winner.kind==='default'?'ارسال به دروازهٔ پیش‌فرض':'ارسال از مسیر ایستا';
 const reason=own?'مقصد همان آدرس رابط است؛ گام بعدی لازم نیست.':!winner?'مقصد در هیچ‌یک از پیشوندهای جدول نیست و دروازهٔ پیش‌فرض هم تعریف نشده است.':tie?'پیشوند مسیر مستقیم و ایستا یکسان است؛ در این مدل مسیر مستقیم ترجیح دارد.':winner.kind==='default'?'هیچ مسیر منطبقِ مشخص‌تری وجود ندارد.':'طولانی‌ترین پیشوند منطبق انتخاب شد.';
 const details=[['آدرس رابط',cidr(4,link.n,link.p)],['مقصد',address],['تصمیم',decision,'text'],['مسیر برنده',winner?net(winner):'—',winner?'mono':'text'],['گام بعدی',target??'—',target?'mono':'text']];
 const steps=[step('شبکهٔ مستقیم را از آدرس رابط بساز',`${cidr(4,link.n,link.p)} → ${cidr(4,link.lo,link.p)}`),step('مقصد را با پیشوندهای جدول مقایسه کن',address,`${fa(matching.length)} پیشوند منطبق است.`),step(decision,winner?`${net(winner)} → ${target}`:'',reason)];
 const listing=`<div class="outlist" aria-label="مسیرها به ترتیب اولویت">${routes.map(r=>`<div class="out-item"><div><strong>${mono(net(r))}</strong><span>${routeNames[r.kind]}${r.hop===null?'':` · گام بعدی: ${mono(format(4,r.hop))}`}</span><span>${r===winner?'مسیر برنده':r.matches?'منطبق، انتخاب نشد':'نامنطبق'}</span></div></div>`).join('')}</div>`;
 $('route-out').innerHTML=header('نتیجهٔ مسیریابی',copyBtn('route',copyRows(details)))+rows(details)+terminal(steps)+listing+note('نتیجه فقط انتخاب گام اول را نشان می‌دهد؛ در دسترس بودن روتر یا رسیدن بسته بررسی نمی‌شود.');
}
// خطا، بیلدیریش و اَل ایله کپی.
function showError(scope,message=''){
 const el=$(scope+'-error');el.textContent=message;el.hidden=!message;
}
function present(out,message='نتیجه آماده است.'){
 $(out).focus({preventScroll:true});$(out).scrollIntoView({block:'nearest'});say(message);
}
let toastTimer;
function say(message){$('toast').textContent=message;clearTimeout(toastTimer);toastTimer=setTimeout(()=>$('toast').textContent='',2800);}
async function copy(text){
 try{await navigator.clipboard.writeText(text);say('کپی شد.');return;}catch{}
 const field=$('copy-manual');field.value=text;$('copy-dialog').showModal();field.focus();field.select();
 try{if(document.execCommand('copy')){$('copy-dialog').close();say('کپی شد.');}}catch{}
}
function paintIdle(scope){$(scope+'-out').innerHTML=terminal([],'READY');}
for(const scope of ['calc','classes','split','tools','route']) paintIdle(scope);
function resetOut(scope){paintIdle(scope);clearCopy(scope);showError(scope);}
function calcFailed(scope,message){clearCopy(scope);showError(scope,message);$(scope+'-out').innerHTML=terminal([],'ERROR',message);}
// فرم‌لر: سئچیله‌ن ایشین خانالارینی آچ و حسابی باشلات.
function modeSplit(){
 const mode=val('split-mode');
 for(const m of ['prefix','count','vlsm']) $('split-'+m+'-field').hidden=m!==mode;
 splitState=null;resetOut('split');
}
function modeTools(){
 const mode=val('tool-mode');
 for(const m of ['convert','membership','summarize']) $('tool-'+m+'-fields').hidden=m!==mode;
 $('tools-action').textContent={convert:'تبدیل آدرس',membership:'بررسی عضویت',summarize:'ادغام بازه‌ها'}[mode];
 summaryState=null;resetOut('tools');
}
$('split-mode').addEventListener('change',modeSplit);
$('tool-mode').addEventListener('change',modeTools);
$('convert-family').addEventListener('change',()=>{
 $('convert-input').placeholder=val('convert-family')==='4'?'192.168.1.34':'2001:db8::1';resetOut('tools');
});
$('calc-form').addEventListener('submit',evt=>{
 evt.preventDefault();showError('calc');
 let b;
 try{b=parseBlock(val('address'),val('prefix'));}catch(e){calcFailed('calc',e.message);return;}
 renderCalc(b);present('calc-out');saveCalc(b);
});
$('classes-form').addEventListener('submit',evt=>{
 evt.preventDefault();showError('classes');
 let result;
 try{result=analyzeClass(val('class-address'));}catch(e){calcFailed('classes',e.message);return;}
 renderClasses(result);present('classes-out');
});
$('split-form').addEventListener('submit',evt=>{
 evt.preventDefault();showError('split');
 try{
  const b=parseBlock(val('base'),'',true), mode=val('split-mode');
  const raw=val({prefix:'child-prefix',count:'child-count',vlsm:'demands'}[mode]);
  splitState={...splitPlan(b,mode,raw),page:0n,requested:mode==='count'?BigInt(norm(raw)):null};
  renderSplit();present('split-out');
 }catch(e){splitState=null;calcFailed('split',e.message);}
});
$('tools-form').addEventListener('submit',evt=>{
 evt.preventDefault();showError('tools');
 try{
  const mode=val('tool-mode');
  if(mode==='summarize'){
   const result=summarize(val('ranges'));
   summaryState={result,list:result.flatMap(r=>r.list),page:0n};renderSummary();
  }else{
   let detail,title,hint='',trace;
   if(mode==='convert'){
    const f=Number(val('convert-family')), raw=val('convert-input'), n=fromValue(raw,f);
    detail=infoRows(f,n);title='فرمت‌های آدرس';
    trace=[step('ورودی را به عددِ صحیحِ بدون علامت تبدیل می‌کنیم',`${norm(raw)} → ${n}`,`IPv${f} ${fa(width(f))} بیتی است.`),step('همان عدد را در پایهٔ ۱۶ و ۲ می‌نویسیم',`HEX ${detail.find(([key])=>key==='هگزادسیمال')[1]}\nBIN ${binary(f,n)}`),step('عدد را دوباره در قالب استاندارد IP می‌نویسیم',format(f,n),f===4?'چهار گروه ۸ بیتی، هر کدام به‌صورت ده‌دهی.':'هشت گروه ۱۶ بیتی در پایهٔ ۱۶؛ طولانی‌ترین دنبالهٔ چندگروهی صفر با :: کوتاه می‌شود.')];
   }else{
    const ip=parseIP(val('member-ip')), b=parseBlock(val('member-net'),'',true);
    if(ip.f!==b.f) throw Error('نسخهٔ آدرس و شبکه باید یکسان باشد.');
    const inside=ip.n>=b.lo && ip.n<=b.hi;
    title=inside?'آدرس داخل شبکه است':'آدرس خارج از شبکه است';
    trace=[step('دو سر بازهٔ شبکه را از ماسک و وایلدکارد می‌سازیم',`${cidr(b.f,b.lo,b.p)} → [${format(b.f,b.lo)}, ${format(b.f,b.hi)}]`),step('آدرس را با دو سر بازه به‌صورت عددی مقایسه می‌کنیم',`${b.lo} ≤ ${ip.n} ≤ ${b.hi}`,inside?'هر دو شرط برقرارند.':ip.n<b.lo?'آدرس از ابتدای بازه کوچک‌تر است.':'آدرس از انتهای بازه بزرگ‌تر است.')];
    detail=[['عضویت',inside?'داخل شبکه':'خارج از شبکه','text'],['آدرس',format(ip.f,ip.n)],['شبکه',cidr(b.f,b.lo,b.p)],['ابتدای بلوک',format(b.f,b.lo)],['انتهای بلوک',format(b.f,b.hi)]];
    if(inside && b.f===4 && b.p<=30 && (ip.n===b.lo || ip.n===b.hi)) hint=ip.n===b.lo?'این آدرس، آدرس شبکه است و به میزبان اختصاص نمی‌یابد.':'این آدرس، برادکست شبکه است و به میزبان اختصاص نمی‌یابد.';
   }
   clearCopy('tools');$('tools-out').innerHTML=header(title,copyBtn('tools',copyRows(detail)))+terminal(trace)+rows(detail)+(hint?note(hint):'');
  }
  present('tools-out');
 }catch(e){summaryState=null;calcFailed('tools',e.message);}
});
$('route-form').addEventListener('submit',evt=>{
 evt.preventDefault();showError('route');
 try{
  const result=planRoute(val('route-source'),val('route-dest'),val('route-gateway'),val('route-static'));
  renderRoute(result);present('route-out');
 }catch(e){calcFailed('route',e.message);}
});
// تب‌لر: سون آچیلمیش آزمایشگاه بؤلومونو یاددا ساخلا.
let practicePanel='calc';
function openPanel(name){
 const practice=['calc','classes','split','tools','route','network'];
 if(name==='practice') name=practicePanel;
 const inPractice=practice.includes(name);
 if(inPractice) practicePanel=name;
 $('practice-nav').hidden=!inPractice;
 for(const key of ['learn','review',...practice,'history','guide']) $('panel-'+key).hidden=key!==name;
 for(const btn of document.querySelectorAll('[data-tab]')) btn.setAttribute('aria-pressed',String(btn.dataset.tab===name||(inPractice&&btn.dataset.tab==='practice')||(name==='review'&&btn.dataset.tab==='learn')));
 if(name==='history') refreshHistory();
 else $('history-confirm').hidden=true;
}
// نمونه‌لر: خانالاری دولدور، سونرا حسابی اَل ایله ایشلت.
const examples={
 calc4:['calc',{address:'192.168.1.34/24',prefix:''},'address'],
 calc6:['calc',{address:'2001:db8:12::34/64',prefix:''},'address'],
 classB:['classes',{'class-address':'172.16.5.34/24'},'class-address'],
 splitPrefix:['split',{'split-mode':'prefix',base:'10.0.0.0/24','child-prefix':'26'},'base'],
 splitCount:['split',{'split-mode':'count',base:'10.0.0.0/24','child-count':'3'},'base'],
 splitVlsm:['split',{'split-mode':'vlsm',base:'10.0.0.0/24',demands:'اداری: ۵۰\nمهمان: ۲۰'},'base'],
 convert:['tools',{'tool-mode':'convert','convert-family':'4','convert-input':'0xC0A80122'},'convert-input'],
 member:['tools',{'tool-mode':'membership','member-ip':'192.168.1.34','member-net':'192.168.1.0/24'},'member-ip'],
 summary:['tools',{'tool-mode':'summarize',ranges:'192.0.2.8 - 192.0.2.15\n192.0.2.16/28'},'ranges'],
 routeLocal:['route',{'route-source':'192.168.1.34/24','route-dest':'192.168.1.80','route-gateway':'','route-static':''},'route-source'],
 routeDefault:['route',{'route-source':'192.168.1.34/24','route-dest':'203.0.113.42','route-gateway':'192.168.1.1','route-static':''},'route-source'],
 routeSpecific:['route',{'route-source':'192.168.1.34/24','route-dest':'203.0.113.42','route-gateway':'192.168.1.1','route-static':'203.0.113.0/24 192.168.1.2\n203.0.113.0/25 192.168.1.3'},'route-source']
};
function loadExample(key){
 const [scope,fields,focus]=examples[key];
 for(const [id,value] of Object.entries(fields)) $(id).value=value;
 if(scope==='split') modeSplit();
 else if(scope==='tools'){modeTools();if(key==='convert') $('convert-family').dispatchEvent(new Event('change'));}
 else resetOut(scope);
 openPanel(scope);$(focus).focus({preventScroll:true});$('panel-'+scope).scrollIntoView({block:'start'});say('نمونه بارگذاری شد. برای دیدن مراحل، آن را اجرا کنید.');
}
// درس‌لر: مثال، سوآل و جوابین آچیقلاماسی.
const lessons=[
 {id:'cidr',name:'پیشوند در IPv4',title:'عدد بعد از اسلش چه می‌گوید؟',lead:'در 192.168.1.34/24، عدد ۲۴ می‌گوید چند بیتِ اول آدرس بخش شبکه‌اند. بقیهٔ بیت‌ها جای آدرس‌های مختلفِ همان شبکه را مشخص می‌کنند.',visual:'پیشوند را تغییر بده و اندازهٔ بلوک را ببین',points:['برای پیدا کردن ابتدای بلوک، همهٔ بیت‌های میزبان را صفر کن؛ در مثال /24 به 192.168.1.0 می‌رسی.','هرچه پیشوند طولانی‌تر شود، بیت کمتری برای میزبان می‌ماند و بلوک کوچک‌تر می‌شود.'],q:'در IPv4، یک بلوک /26 چند آدرس دارد؟',choices:['۲۶ آدرس','۶۴ آدرس','۲۵۶ آدرس'],answer:1,why:'از ۳۲ بیت، ۶ بیت برای میزبان می‌ماند. ۲ به توان ۶ می‌شود ۶۴ آدرس؛ این تعداد کل است، نه تعداد آدرس‌های قابل‌اختصاص معمول.',hint:'اول ۲۶ را از ۳۲ کم کن؛ هر بیتِ باقی‌مانده دو حالت دارد.',example:'calc4'},
 {id:'ipv6',name:'خواندن IPv6',title:'همان پیشوند، آدرسی بلندتر',lead:'IPv6 به‌جای ۳۲ بیت، ۱۲۸ بیت دارد. قانون پیشوند همان است، اما برای خواندن آدرس از گروه‌های هگزادسیمال استفاده می‌کنیم.',visual:'در این مثال، /64 آدرس را دو نیم می‌کند',strip:[['2001:db8:12:0','۶۴ بیتِ پیشوند'],['0:0:0:34','۶۴ بیتِ باقی‌مانده']],points:['در هر گروه می‌توان صفرهای ابتدایی را حذف کرد.','برای کوتاه‌نویسی چند گروه صفرِ پیاپی، فقط یک بار در آدرس از :: استفاده کن.'],q:'در IPv6، پس از پیشوند /64 چند بیت باقی می‌ماند؟',choices:['۳۲ بیت','۴۸ بیت','۶۴ بیت'],answer:2,why:'در آدرس ۱۲۸ بیتی، ۱۲۸ منهای ۶۴ برابر ۶۴ است. IPv6 برادکست هم ندارد.',hint:'طول کل آدرس IPv6 را در نظر بگیر، نه طول IPv4.',example:'calc6'},
 {id:'split',name:'تقسیم هم‌اندازه',title:'یک شبکه را به چند زیرشبکه تقسیم کن',lead:'فرض کن یک بلوک /24 داری و می‌خواهی آن را به چهار بخش هم‌اندازه تقسیم کنی. برای شماره‌گذاری چهار بخش، دو بیت لازم است.',visual:'چهار زیرشبکهٔ /26 در بلوک 10.0.0.0/24',strip:[['.0','شروع اول'],['.64','شروع دوم'],['.128','شروع سوم'],['.192','شروع چهارم']],points:['دو بیت را از بخش میزبان به پیشوند اضافه کن: /24 به /26 می‌رسد.','هر بلوک ۶۴ آدرس دارد؛ برای رسیدن به شروع بلوک بعدی، ۶۴ تا جلو برو.'],q:'اگر همین /24 را به بلوک‌های /27 تقسیم کنی، چند بلوک می‌گیری؟',choices:['۸ بلوک','۴ بلوک','۳ بلوک'],answer:0,why:'۳ بیت به پیشوند اضافه شده است. ۳ بیت، ۸ ترکیب متفاوت می‌سازد.',hint:'اختلاف دو پیشوند، تعداد بیت‌هایی است که زیرشبکه‌ها را شماره‌گذاری می‌کنند.',example:'splitPrefix'},
 {id:'vlsm',name:'تقسیم براساس نیاز',title:'همهٔ زیرشبکه‌ها لازم نیست هم‌اندازه باشند',lead:'یک کلاس ۵۰ دستگاه دارد و کلاس دیگری ۲۰ دستگاه. اگر برای هر دو یک اندازه در نظر بگیری، بخشی از فضای آدرس هدر می‌رود. در تقسیم با اندازهٔ متغیر (VLSM)، برای هر گروه کوچک‌ترین بلوکِ کافی را می‌گیریم.',visual:'دو درخواست، دو اندازهٔ بلوک',strip:[['/26','۵۰ میزبان ← ۶۴ آدرس'],['/27','۲۰ میزبان ← ۳۲ آدرس']],points:['برای این زیرشبکه‌های معمول IPv4، دو آدرس برای خود شبکه و برادکست کنار بگذار.','از بزرگ‌ترین درخواست شروع کن تا بلوک‌های بزرگ را راحت‌تر در مرز مناسب جا بدهی.'],q:'برای ۲۰ میزبان، کوچک‌ترین بلوکِ کافی چند آدرس دارد؟',choices:['۱۶ آدرس','۳۲ آدرس','۶۴ آدرس'],answer:1,why:'با دو آدرس رزرو، ۲۲ آدرس لازم است. کوچک‌ترین توانِ ۲ که به ۲۲ برسد یا از آن بیشتر باشد ۳۲ است.',hint:'ابتدا دو آدرس رزرو را اضافه کن؛ اندازهٔ بلوک باید توانی از ۲ باشد.',example:'splitVlsm'},
 {id:'member',name:'عضویت در شبکه',title:'این آدرس به کدام شبکه تعلق دارد؟',lead:'برای بررسی عضویت، اول مرزهای بلوک را پیدا کن. آدرس فقط وقتی عضو است که بین ابتدا و انتهای بلوک باشد؛ خودِ دو مرز هم داخل بلوک‌اند.',visual:'دو مرز بلوک 192.168.1.0/24',strip:[['192.168.1.0','اولین آدرس'],['192.168.1.255','آخرین آدرس']],points:['آدرس 192.168.1.34 بین این دو مرز است.','عضو بودن با قابل‌اختصاص بودن فرق دارد: در این مثال آدرس آخر عضو بلوک است، اما برای برادکست رزرو شده است.'],q:'کدام آدرس داخل این بلوک نیست؟',choices:['192.168.1.0','192.168.1.255','192.168.2.1'],addressChoices:true,answer:2,why:'192.168.2.1 از انتهای بلوک جلوتر است. دو گزینهٔ دیگر همان مرزهای بلوک‌اند.',hint:'خودِ آدرس‌های مرزی هم عضو بلوک‌اند. دنبال آدرسی بیرون از آن دو بگرد.',example:'member'},
 {id:'classes',name:'کلاس‌های IPv4',title:'کلاس تاریخی با پیشوند یکی نیست',lead:'آدرس 172.16.5.34 در کلاس تاریخی B است، پس اگر با قاعدهٔ قدیمی حساب کنیم، پیشوندش /16 است. اما در 172.16.5.34/24، خودِ /24 اندازهٔ شبکه را تعیین می‌کند.',visual:'دو روش، دو بلوک برای یک آدرس',strip:[['172.16.0.0/16','بلوک تاریخی کلاس B'],['172.16.5.0/24','بلوک CIDR ورودی']],points:['بیت‌های آغازین الگوهای کلاس A تا E را مشخص می‌کنند؛ کلاس D و E ماسک پیش‌فرض شبکهٔ عادی ندارند.','در CIDR، ماسک تاریخی جای پیشوند نوشته‌شده را نمی‌گیرد. IPv6 هم این کلاس‌ها را ندارد.'],q:'در 172.16.5.34/24 کدام بلوک، نتیجهٔ محاسبه با CIDR است؟',choices:['172.16.0.0/16','172.16.5.0/24','172.0.0.0/8'],addressChoices:true,answer:1,why:'پیشوند /24 باعث می‌شود سه اکتت اول ثابت بمانند و اکتت آخر برای آدرس شبکه صفر شود.',hint:'به عدد بعد از اسلش نگاه کن، نه به کلاس آدرس.',example:'classB'},
 {id:'routing',name:'دروازه و انتخاب مسیر',title:'گام بعدی بسته را پیدا کن',lead:'وقتی مقصد روی شبکهٔ مستقیم باشد و مسیر مشخص‌تری وجود نداشته باشد، آدرس خود مقصد گام بعدی است. برای شبکه‌های دیگر ممکن است از روترِ یک مسیر ایستا یا از دروازهٔ پیش‌فرض استفاده کنیم.',visual:'پیشوندهای منطبق برای مقصد 203.0.113.42',strip:[['/0','پیش‌فرض'],['/24','مسیر ایستا'],['/25','مسیر ایستای دقیق‌تر']],points:['فقط پیشوندهای منطبق را مقایسه کن؛ هرچه طول پیشوند بیشتر باشد، مسیر دقیق‌تر است.','دروازهٔ پیش‌فرض مسیر 0.0.0.0/0 است. اگر مسیر مشخص‌تری منطبق نباشد و دروازه هم تعریف نشده باشد، مسیر پیدا نمی‌شود.','در این مدل تک‌رابطی، روترِ گام بعدی باید در زیرشبکهٔ رابط باشد. انتخاب گام بعدی به معنای رسیدن بسته نیست.'],q:'اگر هر سه مسیر بالا با مقصد منطبق باشند، کدام مسیر برنده می‌شود؟',choices:['0.0.0.0/0','203.0.113.0/24','203.0.113.0/25'],addressChoices:true,answer:2,why:'هر سه منطبق‌اند، ولی /25 بیشترین بیتِ مشترک با مقصد را الزام می‌کند و مشخص‌ترین مسیر است.',hint:'طول پیشوندهای منطبق را با هم مقایسه کن، نه ترتیب ردیف‌ها را.',example:'routeSpecific'}
 ,...networkLessons
];
// درسین ID-سینی دَییشمه کی، ساخْلانمیش ایلرله‌مه ایتمه‌سین.
const courseKey='prefix-class-v1';
let activeLesson=0, visualPrefix=24, completed=new Set();
const answers=new Map();
try{
 const saved=JSON.parse(localStorage.getItem(courseKey));
 if(saved&&Array.isArray(saved.done)) completed=new Set(lessons.filter(l=>saved.done.includes(l.id)).map(l=>l.id));
 const savedIndex=lessons.findIndex(l=>l.id===saved?.active);
 if(savedIndex>=0) activeLesson=savedIndex;
}catch{}
function saveCourse(){
 try{localStorage.setItem(courseKey,JSON.stringify({active:lessons[activeLesson].id,done:[...completed]}));}catch{}
}
// درس و تمرینین گؤرونوشونو یئنیله.
function renderCourseStatus(){
 $('course-progress').max=lessons.length;
 $('course-progress').value=completed.size;
 $('course-label').textContent=`${fa(completed.size)} از ${fa(lessons.length)} درس کامل شده`;
 const links=$('lesson-links');
 if(!links.children.length) links.innerHTML=lessons.map((l,i)=>`<li><button type="button" class="lesson-link" data-lesson="${i}"><span class="lesson-num">${fa(i+1)}</span>${esc(l.name)}<small></small></button></li>`).join('');
 links.querySelectorAll('button').forEach((btn,i)=>{
  btn.setAttribute('aria-current',String(i===activeLesson));
  btn.querySelector('small').textContent=completed.has(lessons[i].id)?'کامل':'';
 });
}
function renderPrefixVisual(){
 const host=32-visualPrefix;
 $('bit-grid').innerHTML=Array.from({length:4},(_,octet)=>
   `<span>${Array.from({length:8},(_,bit)=>`<i${octet*8+bit<visualPrefix?' class="is-network"':''}></i>`).join('')}</span>`
  ).join('');
 $('bits-diagram').innerHTML=`<span><b>${fa(visualPrefix)}</b><small>بیتِ شبکه</small></span><span><b>${fa(host)}</b><small>بیتِ میزبان</small></span>`;
 $('bits-count').textContent=`${fa(2**host)} آدرس در هر بلوک`;
 for(const btn of document.querySelectorAll('[data-demo-prefix]')) btn.setAttribute('aria-pressed',String(Number(btn.dataset.demoPrefix)===visualPrefix));
}
const lessonText=s=>esc(s).replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?|[0-9a-f]*(?::[0-9a-f]*){2,}(?:\/\d{1,3})?|\/\d{1,3}/gi,t=>mono(t));
function renderFeedback(){
 const l=lessons[activeLesson], picked=answers.get(l.id), feedback=$('lesson-feedback');
 for(const btn of document.querySelectorAll('[data-answer]')) btn.setAttribute('aria-pressed',String(Number(btn.dataset.answer)===picked));
 const right=picked===l.answer;
 feedback.hidden=picked===undefined;
 feedback.classList.toggle('is-right',right);
 feedback.innerHTML=picked===undefined?'':lessonText(right?`درست است. ${l.why}`:`دوباره امتحان کن. ${l.hint}`);
 $('course-end').hidden=completed.size!==lessons.length;
}
function renderLesson(){
 const l=lessons[activeLesson];
 const visual=l.strip?`<div class="diagram-strip">${l.strip.map(([value,label])=>`<span><b>${esc(value)}</b><small>${esc(label)}</small></span>`).join('')}</div>`:`<div class="prefix-choices" aria-label="انتخاب پیشوند" role="group">${[24,26,28].map(p=>`<button type="button" class="btn" data-demo-prefix="${p}">/${p}</button>`).join('')}</div><div id="bit-grid" class="bit-grid" aria-hidden="true"></div><div id="bits-diagram" class="diagram-strip"></div><p id="bits-count" aria-live="polite"></p>`;
 const action=l.scenario?`data-scenario="${l.scenario}"`:`data-example="${l.example}"`;
 const next=activeLesson+1<lessons.length?`data-lesson="${activeLesson+1}"`:'data-review-start';
 $('lesson-content').innerHTML=`<div class="lesson-tag">درس ${fa(activeLesson+1)} از ${fa(lessons.length)} · ${esc(l.name)}</div><h2 id="lesson-title" tabindex="-1">${esc(l.title)}</h2><p class="lesson-lead" dir="auto">${lessonText(l.lead)}</p><div class="lesson-visual"><h3>${lessonText(l.visual)}</h3>${visual}</div><ol class="lesson-points">${l.points.map(p=>`<li>${lessonText(p)}</li>`).join('')}</ol><section class="lesson-quiz" aria-labelledby="quiz-title"><h3 id="quiz-title">نوبت تو</h3><p>${lessonText(l.q)}</p><div class="answer-options">${l.choices.map((choice,i)=>`<button type="button" class="btn" data-answer="${i}">${l.addressChoices?mono(choice):esc(choice)}</button>`).join('')}</div><p id="lesson-feedback" class="feedback" role="status" hidden></p></section><div class="lesson-actions"><button type="button" class="btn" ${action}>امتحان در آزمایشگاه</button><button type="button" class="btn primary" ${next}>${activeLesson+1<lessons.length?'درس بعد':'آزمون مرور دوره'} ${icon('arrow')}</button></div><p class="lesson-end" id="course-end" hidden>همهٔ درس‌ها را کامل کردی.</p>`;
 if(!l.strip) renderPrefixVisual();
 renderFeedback();
 renderCourseStatus();
}
const wideLessons=matchMedia('(min-width: 760px)');
function setMapLayout(){ $('lesson-map').open=wideLessons.matches; }
wideLessons.addEventListener('change',setMapLayout);
setMapLayout();
renderLesson();
function showLesson(index){
 activeLesson=index;visualPrefix=24;saveCourse();renderLesson();
 if(!wideLessons.matches) $('lesson-map').open=false;
 $('lesson-title').focus();
}
// شبیه‌ساز: سئچیلمیش سناریونون بیر آددیمینی گؤستر؛ آغا هئچ نه گؤندرمه.
const scenarioTopics=new Map(Object.entries(networkLabs).flatMap(([id,lab])=>Object.keys(lab.cases).map(key=>[key,id])));
let simIndex=0;
$('network-topic').innerHTML=Object.entries(networkLabs).map(([id,lab])=>`<option value="${esc(id)}">${esc(lab.title)}</option>`).join('');
function loadScenarios(scenario){
 const lab=networkLabs[val('network-topic')];
 $('network-case').innerHTML=Object.entries(lab.cases).map(([id,item])=>`<option value="${esc(id)}">${esc(item.name)}</option>`).join('');
 if(scenario) $('network-case').value=scenario;
 $('network-intro').innerHTML=lessonText(lab.intro);
 const index=lessons.findIndex(l=>scenarioTopics.get(l.scenario)===val('network-topic'));
 $('network-lesson').dataset.simLesson=index;
 renderSimulation(0);
}
function renderSimulation(nextIndex){
 const {name,steps}=networkLabs[val('network-topic')].cases[val('network-case')];
 simIndex=Math.min(steps.length-1,Math.max(0,nextIndex));
 const last=simIndex===steps.length-1;
 const [title,op,supplement]=steps[simIndex];
 $('network-step').innerHTML=`<p class="sim-count">گام ${fa(simIndex+1)} از ${fa(steps.length)}${last?' · پایان سناریو':''}</p>`+terminal([step(title,op,supplement)],last?'DONE':'STEP','','ردگیری پیام‌ها',simIndex);
 const prev=document.querySelector('[data-sim-step="prev"]'), next=document.querySelector('[data-sim-step="next"]');
 prev.setAttribute('aria-disabled',String(simIndex===0));next.setAttribute('aria-disabled',String(last));
 clearCopy('network');
 $('network-copy').innerHTML=copyBtn('network',[name,...steps.map(([t,o,s],i)=>`${fa(i+1)}. ${t}\n${o}\n${s}`)].join('\n\n'),'کپی همهٔ گام‌ها',true);
}
function showScenario(id){
 $('network-topic').value=scenarioTopics.get(id);
 loadScenarios(id);openPanel('network');$('network-title').focus();
}
$('network-topic').addEventListener('change',()=>loadScenarios());
$('network-case').addEventListener('change',()=>renderSimulation(0));
loadScenarios();
// مرورون جوابلاری بو صفحه آچیق قالانجا یاددا ساخْلانیر، درس ایلرله‌مه‌سی آیری قالیر.
let reviewIndex=0;
const reviewAnswers=[];
function renderReview(){
 const total=networkReview.length, q=networkReview[reviewIndex];
 $('review-progress').max=total;
 $('review-progress').value=reviewAnswers.length;
 $('review-progress-label').textContent=`${fa(reviewAnswers.length)} از ${fa(total)} سؤال پاسخ داده شده`;
 if(!q){
  const score=reviewAnswers.filter((answer,i)=>answer===networkReview[i].answer).length;
  $('review-content').innerHTML=`<section class="lesson-quiz"><h3 id="review-question" tabindex="-1">نتیجهٔ آزمون</h3><p>${fa(score)} پاسخ درست از ${fa(total)} سؤال</p><div class="lesson-actions"><button class="btn primary" type="button" data-review-reset>آزمون دوباره</button></div></section>`;
  return;
 }
 $('review-content').innerHTML=`<section class="lesson-quiz" aria-labelledby="review-question"><p class="lesson-tag">سؤال ${fa(reviewIndex+1)} از ${fa(total)} · ${esc(q.topic)}</p><h3 id="review-question" tabindex="-1">${lessonText(q.q)}</h3><div class="answer-options">${q.choices.map((choice,i)=>`<button type="button" class="btn" data-review-answer="${i}" aria-pressed="false">${q.addressChoices?mono(choice):esc(choice)}</button>`).join('')}</div><p class="feedback" id="review-feedback" role="status"></p><div class="lesson-actions" id="review-actions" hidden><button class="btn primary" type="button" data-review-next>${reviewIndex+1<total?'سؤال بعد':'مشاهدهٔ نتیجه'} ${icon('arrow')}</button></div></section>`;
 if(reviewAnswers[reviewIndex]!==undefined) showReviewFeedback();
}
function showReviewFeedback(){
 const q=networkReview[reviewIndex], picked=reviewAnswers[reviewIndex], correct=picked===q.answer;
 $('review-progress').value=reviewAnswers.length;
 $('review-progress-label').textContent=`${fa(reviewAnswers.length)} از ${fa(networkReview.length)} سؤال پاسخ داده شده`;
 for(const choice of $('review-content').querySelectorAll('[data-review-answer]')){
  const i=Number(choice.dataset.reviewAnswer);
  choice.setAttribute('aria-pressed',String(i===picked));
  choice.setAttribute('aria-disabled','true');
 }
 const feedback=$('review-feedback');
 feedback.classList.toggle('is-right',correct);
 feedback.innerHTML=(correct?'درست است. ':'پاسخ درست: '+(q.addressChoices?mono(q.choices[q.answer]):esc(q.choices[q.answer]))+' · ')+lessonText(q.why);
 $('review-actions').hidden=false;
}
function openReview(){
 renderReview();openPanel('review');$('review-title').focus();
}
// اثرین ایمضاسی: دویمه آدلا بایت‌لری دَییشیر.
const signatureButton=$('signature');
const signatureMotion=matchMedia('(prefers-reduced-motion: no-preference)');
signatureButton.addEventListener('animationend',({target,animationName})=>{
 if(target.id==='signature-name' && animationName==='signature-reveal') signatureButton.classList.remove('is-signaling');
});
signatureMotion.addEventListener('change',()=>signatureButton.classList.remove('is-signaling'));
signatureButton.addEventListener('click',({currentTarget})=>{
 const revealed=currentTarget.getAttribute('aria-pressed')==='false';
 const name=revealed?'حسین رسولی':'Golden Rakham';
 const lang=revealed?'fa':'en';
 currentTarget.setAttribute('aria-pressed',String(revealed));
 for(const id of ['signature-name','signature-announcement']){
  $(id).lang=lang;
  $(id).textContent=name;
 }
 // 47 و 52، G و R حرف‌لرینین هگز ASCII کُدودور؛ بیت‌لر اَینن قالیر.
 $('signature-byte-1').textContent=revealed?'G':'47';
 $('signature-byte-2').textContent=revealed?'R':'52';
 // تئز-تئز باسیلاندا دا ایشیق یئنه اَولدن گئتسین.
 if(signatureMotion.matches){
  if(currentTarget.classList.contains('is-signaling')){
   currentTarget.classList.remove('is-signaling');
   void currentTarget.offsetWidth;
  }
  currentTarget.classList.add('is-signaling');
 }
});
// سونرادان یارانان دویمه‌لرین باسیلماسینی دا بورادا توت.
document.addEventListener('click',evt=>{
 const btn=evt.target.closest('button');if(!btn) return;
 if(btn.dataset.tab) openPanel(btn.dataset.tab);
 if(btn.dataset.lesson!==undefined) showLesson(Number(btn.dataset.lesson));
 if(btn.dataset.scenario) showScenario(btn.dataset.scenario);
 if(btn.dataset.simLesson!==undefined){openPanel('learn');showLesson(Number(btn.dataset.simLesson));}
 if(btn.dataset.simStep&&btn.getAttribute('aria-disabled')!=='true') renderSimulation({prev:simIndex-1,next:simIndex+1,reset:0}[btn.dataset.simStep]);
 if(btn.hasAttribute('data-review-start')) openReview();
 if(btn.dataset.return==='learn'){openPanel('learn');$('lesson-title').focus();}
 if(btn.dataset.reviewAnswer!==undefined&&reviewAnswers[reviewIndex]===undefined){
  reviewAnswers.push(Number(btn.dataset.reviewAnswer));showReviewFeedback();
 }
 if(btn.hasAttribute('data-review-next')){reviewIndex++;renderReview();$('review-question').focus();}
 if(btn.hasAttribute('data-review-reset')){reviewIndex=0;reviewAnswers.length=0;renderReview();$('review-question').focus();}
 if(btn.dataset.demoPrefix){visualPrefix=Number(btn.dataset.demoPrefix);renderPrefixVisual();}
 if(btn.dataset.answer!==undefined){
  const l=lessons[activeLesson], answer=Number(btn.dataset.answer);
  answers.set(l.id,answer);
  if(answer===l.answer){completed.add(l.id);saveCourse();renderCourseStatus();}
  renderFeedback();
 }
 if(btn.dataset.example) loadExample(btn.dataset.example);
 if(btn.dataset.copy){const obj=copyStore.get(Number(btn.dataset.copy));if(obj)copy(obj.text);}
 if(btn.dataset.page){
  const [scope,how]=btn.dataset.page.split(':'), delta=how==='next'?1n:-1n;
  if(scope==='split'){splitState.page+=delta;renderSplit();present('split-out','صفحهٔ '+fa(splitState.page+1n));}
  else{summaryState.page+=delta;renderSummary();present('tools-out','صفحهٔ '+fa(summaryState.page+1n));}
 }
 if(btn.dataset.entry){
  $('address').value=btn.dataset.entry;$('prefix').value='';openPanel('calc');$('calc-form').requestSubmit();
 }
});
// حساب تاریخچه‌سی: بانکین نسخه‌سینه گؤره ساختارینی یئنیله.
const MIGRATIONS=[`CREATE TABLE ip_history (cidr TEXT PRIMARY KEY, network TEXT NOT NULL, family INTEGER NOT NULL, seen INTEGER NOT NULL)`];
const browserHistoryKey='prefix-network-history-v1';
const useAppHistory=Boolean(window.gap?.db);
const historyDB=(async()=>{
 if(!useAppHistory) return false;
 try{
  const [{user_version}]=await gap.db.query('PRAGMA user_version');
  for(let step=user_version;step<MIGRATIONS.length;step++) await gap.db.batch([[MIGRATIONS[step]],[`PRAGMA user_version = ${step+1}`]]);
  return true;
 }catch{return false;}
})();
// یازیلان حساب‌لار نوبتله ساخْلانیر.
let pending=Promise.resolve();
// وئبده تاریخچه مرورگرین اؤز یئرینه یازیلیر؛ اپده اَولکی بانک قالیر.
function readBrowserHistory(){
 const entries=JSON.parse(localStorage.getItem(browserHistoryKey)??'[]');
 return Array.isArray(entries)?entries.filter(r=>r&&typeof r.cidr==='string'&&typeof r.network==='string'&&[4,6].includes(r.family)).slice(0,30):[];
}
function saveCalc(b){
 const entry={cidr:cidr(b.f,b.n,b.p),network:cidr(b.f,b.lo,b.p),family:b.f,seen:Date.now()};
 pending=pending.then(async()=>{
  try{
   if(!useAppHistory){
    const entries=[entry,...readBrowserHistory().filter(r=>r.cidr!==entry.cidr)].slice(0,30);
    localStorage.setItem(browserHistoryKey,JSON.stringify(entries));return;
   }
   if(!await historyDB) throw Error();
   await gap.db.batch([['INSERT OR REPLACE INTO ip_history (cidr, network, family, seen) VALUES (?, ?, ?, ?)',[entry.cidr,entry.network,entry.family,entry.seen]],['DELETE FROM ip_history WHERE cidr IN (SELECT cidr FROM ip_history ORDER BY seen DESC, cidr LIMIT -1 OFFSET 30)']]);
  }catch{say('محاسبه انجام شد، اما ذخیرهٔ تاریخچه ناموفق بود.');}
 });
}
function historyMessage(message){$('history-list').innerHTML=`<p class="help">${esc(message)}</p>`;$('ask-clear').hidden=true;}
async function refreshHistory(){
 await pending;
 if(useAppHistory && !await historyDB){historyMessage('تاریخچه در این محیط در دسترس نیست.');return;}
 try{
  const entries=useAppHistory?await gap.db.query('SELECT cidr, network, family FROM ip_history ORDER BY seen DESC, cidr LIMIT 30'):readBrowserHistory();
  if(!entries.length){historyMessage('هنوز محاسبه‌ای ذخیره نشده است؛ از «محاسبهٔ شبکه» در آزمایشگاه شروع کنید.');return;}
  $('ask-clear').hidden=false;
  $('history-list').innerHTML=`<div class="outlist">${entries.map(r=>`<button type="button" class="out-item history-entry" data-entry="${esc(r.cidr)}"><div><strong>${mono(r.cidr)}</strong><span>${mono('IPv'+r.family)} · شبکه ${mono(r.network)}</span></div>${icon('arrow')}</button>`).join('')}</div>`;
 }catch{historyMessage('خواندن تاریخچه ممکن نبود.');}
}
$('ask-clear').addEventListener('click',()=>{$('history-confirm').hidden=false;$('cancel-clear').focus();});
$('cancel-clear').addEventListener('click',()=>{$('history-confirm').hidden=true;$('ask-clear').focus();});
$('clear-history').addEventListener('click',async()=>{
 $('clear-history').disabled=true;
 pending=pending.then(async()=>{
  try{
   if(useAppHistory){if(!await historyDB) throw Error();await gap.db.run('DELETE FROM ip_history',[]);}
   else localStorage.removeItem(browserHistoryKey);
   say('تاریخچه پاک شد.');
  }catch{say('پاک کردن تاریخچه ناموفق بود.');}
 });
 await pending;$('clear-history').disabled=false;$('history-confirm').hidden=true;refreshHistory();document.querySelector('[data-tab="history"]').focus();
});
