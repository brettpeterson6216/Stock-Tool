/* The home page tour, "Focus the lens", for signed-out visitors.

   Designed with Astra (v4) and folded into the site: the site's own top bar,
   footer, fonts and plan tokens; live data from /api/tour (routes/tour.js),
   with the dated snapshot in /app/tour-data.json if that is unavailable.
   Order: chart, projections, financials, LensScore, lessons. */
'use strict';
async function start(){
 const $=q=>document.querySelector(q),all=q=>Array.from(document.querySelectorAll(q))
 let data=null
 for(const url of ['/api/tour','/app/tour-data.json']){
   // Live data gets 1.5 s; after that the dated snapshot draws the page, so the hero is never left empty.
   const ctl=new AbortController(),timer=url==='/api/tour'?setTimeout(()=>ctl.abort(),1500):0
   try{const r=await fetch(url,{credentials:'same-origin',signal:ctl.signal});if(r.ok){data=await r.json();break}}catch(_){ /* try the next */ }
   finally{clearTimeout(timer)}
 }
 if(!data)return
 const {company:C,bars:{rows:D},score:score,projection:P,financials:F,lessons,plans}=data
 // Panel ids: 0 projection, 1 chart, 2 financials, 3 LensScore, 4 lessons. ORDER is the tour's order.
 const ORDER=[1,0,2,3,4]
 const byId=id=>lessons.find(l=>l.n===id)
 const escapeHTML=s=>String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;')
 const date=(iso,month='long')=>new Date(iso+'T12:00:00Z').toLocaleDateString('en-US',{day:'numeric',month,year:'numeric',timeZone:'UTC'})
 const metric=s=>String(s).replace(/(\$?\d+(?:[.,]\d+)?%?)/g,'<span class="num">$1</span>')
 const money=s=>'<span class="num">'+s+'</span>'
 const company=C.name.split(/[.,]/)[0]
 function track(event,properties){
   try{fetch('/api/track',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({event,properties:Object.assign({page:'home'},properties||{})}),keepalive:true}).catch(()=>{})}catch(_){}
 }
 track('landing_page_view',{tour:'focus-the-lens'})
 document.addEventListener('click',ev=>{if(ev.target.closest('[data-answer]'))track('landing_cta_clicked',{destination:'quiz'})},{once:true})
 document.addEventListener('click',ev=>{const a=ev.target.closest('[data-cta]');if(a)track('landing_cta_clicked',{destination:a.dataset.cta})})
 // The founding offer: shown only while places are left, with the live count.
 const founding=plans.founding
 if(founding){
   fetch('/api/offer').then(r=>r.ok?r.json():null).then(o=>{
     if(!o||!o.open)return
     $('#deal').innerHTML=metric('<b>Founding members: Pro for '+escapeHTML(o.price)+' a year, for as long as you stay subscribed.</b> '+o.remaining+' of '+o.seats+' places left, until '+escapeHTML(o.endsLabel)+'.')
     $('.offer').hidden=false
   }).catch(()=>{})
 }
 const src=$('#tour-source')
 src.insertAdjacentHTML('afterbegin','<span>'+escapeHTML(company)+' example · prices to '+date(C.asOf)+'</span><a href="/research/'+encodeURIComponent(C.ticker)+'" data-cta="example_research">'+escapeHTML(C.ticker)+' research</a>'+(F.url?'<a href="'+escapeHTML(F.url)+'" target="_blank" rel="noopener">'+escapeHTML(company)+' '+escapeHTML(F.form||'10-Q')+'</a>':''))
 all('.first').forEach(a=>a.href=byId(1).url)
 all('.learn').forEach((a,i)=>{
  const l=byId([13,9,5,15][i])
  a.href=l.url;a.title=l.title;a.dataset.cta='lesson'+l.n
  a.innerHTML='Learn it: Lesson '+money(l.n)+' · '+escapeHTML(l.title.split(':')[0])+' · <span class="time">'+money(l.minutes)+' min</span>'
 })
 const details=all('.detail')
 details[1].querySelector('p').textContent='Set the growth, margin and multiple yourself and see '+company+"'s bear, base and bull cases side by side, in seconds. No spreadsheet needed."
 all('.copy p').forEach(el=>el.innerHTML=metric(el.innerHTML))
 const field=$('.end input'),message=$('#tour-message'),motion=matchMedia('(prefers-reduced-motion: reduce)')
 all('[data-search]').forEach(b=>b.addEventListener('click',ev=>{ev.preventDefault();$('#end').scrollIntoView({behavior:motion.matches?'auto':'smooth'});setTimeout(()=>field.focus({preventScroll:true}),motion.matches?0:700)}))
 field.oninput=()=>{message.textContent='';field.removeAttribute('aria-invalid')}
 $('.end form').addEventListener('submit',ev=>{
 ev.preventDefault()
 const symbol=field.value.trim().toUpperCase().replace(/^\$/,'')
 if(!/^[A-Z][A-Z0-9]{0,7}([.-][A-Z0-9]{1,3})?$/.test(symbol)){
   message.textContent='Enter a stock ticker, such as AMZN or BRK.B.'
   field.setAttribute('aria-invalid','true');field.focus();return
 }
 track('landing_cta_clicked',{destination:'search'})
 location.assign('/research/'+encodeURIComponent(symbol))
 })
 const f1=v=>v.toFixed(1),MON='Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split(' ')
 const example=escapeHTML(C.ticker)
const fg='#edeef0',mut='#aab0b9',sub='#929aa5',line='#303339',gold='#e5b65a',soft='#f6d9a1',green='#57c895',red='#f17e7a',bg='#131518',pale='#d1d6db';
const round=n=>Math.round(n*100)/100
function txt(x,y,string,size,fill=fg,weight=500,anchor='start',num=false,ls=0){
 return '<text x="'+round(x)+'" y="'+round(y)+'" text-anchor="'+anchor+'" font-size="'+size+'" fill="'+fill+'" font-weight="'+weight+'" letter-spacing="'+ls+'"'+(num?' font-family="IBM Plex Sans"':'')+'>'+string+'</text>'
}
function num(x,y,val,size,color=fg,bold=600,anchor='end',ls=0){return txt(x,y,val,size,color,bold,anchor,true,ls)}
function path(d,c,w=1,dash=''){return '<path d="'+d+'" fill="none" stroke="'+c+'" stroke-width="'+w+'" stroke-linecap="round" stroke-linejoin="round"'+(dash?' stroke-dasharray="'+dash+'"':'')+'/>'}
function rule(x,y,x2,y2,c=line,w=1,dash=''){return path('M'+round(x)+' '+round(y)+'L'+round(x2)+' '+round(y2),c,w,dash)}
function box(x,y,w,h,r,c,stroke='none'){return '<rect x="'+round(x)+'" y="'+round(y)+'" width="'+round(w)+'" height="'+round(h)+'" rx="'+r+'" fill="'+c+'" stroke="'+stroke+'"/>'}
function dot(x,y,r,c){return '<circle cx="'+x+'" cy="'+y+'" r="'+r+'" fill="'+c+'"/>'}
function panel(m,id){
 const W=m?348:744,H=m?474:584,a=m?16:30,b=W-a,w=b-a,sz=m?13:16,sm=m?11.5:14,base=m?33:49
 let s='',o='',direction='x'
 const h=(n,meta)=>txt(a,base,n,m?17:23,fg,650,'start',false,-.55)+txt(b,base-1,meta,sm,mut,500,'end')+rule(a,base+(m?17:23),b,base+(m?17:23))
 if(id==1){
 const B=D.slice(-63), hi=Math.max(...B.map(r=>r[2]))+2,lo=Math.min(...B.map(r=>r[3]))-2
 s+=txt(a,base,example,m?18:24,fg,700,'start',false,-.45)+txt(a,base+(m?18:23),escapeHTML(C.name)+(m?'':'  ·  '+escapeHTML(C.exchange)),sm,mut)
 s+=num(b-(m?57:73),base,'$'+C.price,m?20:26,fg,600,'end',-.55)+num(b,base-1,(C.dayChangePct>=0?'+':'')+C.dayChangePct+'%',m?12:16,C.dayChangePct>=0?green:red)+num(b,base+(m?18:23),date(C.asOf,'short'),sm,mut,400)
 let y=m?83:113
 s+=rule(a,y-(m?21:26),b,y-(m?21:26))
 s+=txt(a,y,'Daily candles',sm,pale,550)+num(a+(m?82:104),y,'3M',sm,gold,600,'start')
 for(let i of [0,1]){
 let x=b-(m?132:194)+i*(m?72:106)
 s+=rule(x,y-4,x+(m?12:21),y-4,i?pale:gold,2)+num(x+(m?17:30),y,i?'MA 50':'MA 20',sm,i?pale:gold,400,'start')}
 let t=y+(m?13:14),bottom=m?277:346,cw=w-(m?34:50),st=cw/B.length,bw=st*.66,X=i=>a+st*(i+.5),Y=v=>bottom-13-(v-lo)/(hi-lo)*(bottom-13-t)
 for(let j=Math.ceil(lo/10)*10;j<=hi;j+=10){
 s+=rule(a,Y(j),a+cw,Y(j),'#292d32')+num(b,Y(j)+4,j,sm,sub,400)}
 const curve=(idx,fn)=>'M'+B.map((r,i)=>round(X(i))+' '+round(fn(r[idx]))).join('L')
 const vm=Math.max(...B.map(r=>r[5]))
 B.forEach((r,i)=>{
 let x=X(i),vh=r[5]/vm*(m?22:30),c=r[4]>=r[1]?green:red
 s+=box(x-bw/2,bottom-vh,bw,vh,0,'#31353a')
 if(i>2&&r[0].slice(0,2)!==B[i-1][0].slice(0,2))s+=rule(x,t,x,bottom,'#25282e',1,'3 5')+txt(x,bottom+17,MON[+r[0].slice(0,2)-1],sm,mut,450,'middle')
 s+=rule(x,Y(r[2]),x,Y(r[3]),c,m?.85:1.15)+box(x-bw/2,Y(Math.max(r[1],r[4])),bw,Math.max(1,Math.abs(Y(r[4])-Y(r[1]))),.5,c)
 })
 o+=path(curve(6,Y),gold,m?1.5:2.3)+path(curve(7,Y),pale,m?1.25:2)
 const ry=m?327:405,my=m?399:493,rh=m?36:48,mh=m?45:58,RY=v=>ry+17+(82-v)/60*rh
 for(let [y,lab,value] of [[ry,'RSI 14',B.at(-1)[8]],[my,'MACD 12, 26, 9',B.at(-1)[9]]]){
 s+=rule(a,y-18,b,y-18)+num(a,y,lab,sm,mut,600,'start')
 o+=num(b,y,value.toFixed(2),sm,soft)}
 o+=box(a,RY(70),cw,RY(30)-RY(70),0,'#242124')+path(curve(8,RY),gold,m?1.4:1.9)
 const mx=Math.max(...B.flatMap(r=>[Math.abs(r[9]),Math.abs(r[10])])),MY=v=>my+11+mh/2-v/mx*mh/2
 o+=rule(a,MY(0),a+cw,MY(0),'#51565c')
 B.forEach((r,i)=>{let d=r[9]-r[10];o+=box(X(i)-bw/2,Math.min(MY(0),MY(d)),bw,Math.abs(MY(d)-MY(0)),0,'#626975')})
 o+=path(curve(9,MY),gold,m?1.5:2)+path(curve(10,MY),pale,m?1.2:1.8)
 }
 if(id===0){
 s+=h('Projection Lab',example+'  ·  Example')
 const title=m?78:108,end=P.endYear||Number(C.asOf.slice(0,4))+P.years
 s+=txt(a,title,'Price in '+end+', three cases',m?15:19,fg,600,'start',false,-.28)
 const top=Math.max(...P.cases.map(c=>c.price2031),C.price)
 const X=v=>a+w*v/top*.93,y0=title+(m?37:48),gap=m?47:51
 const pct=v=>(v>=0?'+':'\u2212')+f1(Math.abs(v))+'%'
 const mx=X(C.price)
 s+=num(mx,y0-(m?20:24),'Today $'+C.price.toFixed(2),sm,mut,500,'middle')
 P.cases.forEach(({name,price2031,perYearPct},i)=>{
   const y=y0+gap*i,base=i===1
   s+=txt(a,y,name,sz,base?gold:pale,base?600:520)+num(a+(m?44:56),y,pct(perYearPct)+' a year',sm,mut,400,'start')
   s+=num(b,y,'$'+price2031,sz+(m?3:5),base?gold:fg)
   s+=box(a,y+10,w*.93,m?8:10,5,'#2b3036')
   o+=box(a,y+10,Math.max(4,X(price2031)-a),m?8:10,5,base?gold:i?soft:'#828d9b')
 })
 o+=rule(mx,y0-(m?13:16),mx,y0+gap*2+(m?22:26),'#c9ccd1',1.2,'3 4')
 let ty=m?250:305
 s+=rule(a,ty-10,b,ty-10)
 s+=txt(a,ty+15,'Today',sm,mut)+num(a+(m?44:56),ty+15,'$'+C.price.toFixed(2),sz,fg,600,'start')+txt(a+w*.47,ty+15,'P/E',sm,mut)+num(a+w*.47+(m?28:34),ty+15,f1(C.pe)+'\u00d7',sz,fg,600,'start')+txt(b-(m?52:64),ty+15,'Horizon',sm,mut,500,'end')+num(b,ty+15,P.years+' years',sz,fg)
 const yy=ty+(m?54:65)
 s+=txt(a,yy,'Scenario',sm,mut)+txt(a+w*.45,yy,'Growth',sm,mut,500,'end')+txt(a+w*.71,yy,'Margin',sm,mut,500,'end')+txt(b,yy,'Exit P/E',sm,mut,500,'end')
 P.cases.forEach(({name,growthPct,netMarginPct,exitPE},i)=>{
   const y=yy+(m?35:44)*(i+1)
   s+=rule(a,y-(m?22:27),b,y-(m?22:27))
   s+=dot(a+4,y-4,3.5,['#828d9b',gold,soft][i])+txt(a+16,y,name,sz,i===1?gold:fg,550)
   s+=num(a+w*.45,y,f1(growthPct)+'%',sz,pale,400)+num(a+w*.71,y,f1(netMarginPct)+'%',sz,pale,400)+num(b,y,exitPE+'\u00d7',sz,i===1?gold:fg)
 })
 s+=txt(a,H-(m?23:26),m?'Example settings. You set your own.':'Example settings: revenue growth, net margin and exit P/E. You set your own.',sm,mut,400)
 }
 if(id===2){
 direction='x'
 s+=h('Income statement',example+'  ·  Quarterly')
 s+=txt(a,m?76:110,escapeHTML(F.units),sm,mut,450)
 let y=m?111:154,step=m?41:50
 const cols=[a,a+w*(m?.525:.56),a+w*(m?.785:.785),b]
 ;[m?'Period':'Quarter ended '+escapeHTML((F.ended||'').replace(/, \d{4}$/,'')),escapeHTML(F.cols[0]),escapeHTML(F.cols[1]),'Change'].forEach((l,i)=>s+=txt(cols[i],y,l,sm-(m?.6:0),i===1?soft:mut,550,i?'end':'start',i===1||i===2))
 F.rows.forEach(({line:l,now,then,colour},i)=>{
 const hl=l==='Operating income',eps=l.includes("EPS")
 let Y=y+(i+1)*step,d=100*(now/then-1),f=v=>eps?'$'+v.toFixed(2):v.toLocaleString('en-US')
 if(hl)s+=box(a-8,Y-step*.62,w+16,step-1,7,'#e5b65a19')
 else s+=rule(a,Y-step*.62,b,Y-step*.62,'#2c3035')
 s+='<a href="'+escapeHTML(F.url||'#')+'" target="_blank" rel="noopener" aria-label="'+escapeHTML(l)+', '+f(now)+' versus '+f(then)+' — '+escapeHTML(company)+' Form '+escapeHTML(F.form||'10-Q')+'">'+box(a-5,Y-step*.62,w+10,step,4,'transparent')
 s+=txt(a,Y,l,sz-(m?.7:0),hl?gold:pale,hl?600:450,'start',false,-.23)
 s+=num(cols[1],Y,f(now),sz,hl?soft:fg)+num(cols[2],Y,f(then),sz,mut,400)+num(b,Y,(d>0?'+':'−')+f1(Math.abs(d))+'%',sz-(m?.7:0),colour==='neutral'?mut:d>0?green:d<0?red:mut,500)+'</a>'
 })
 let t=m?391:498
 s+=rule(a,t-6,b,t-6)+txt(a,t+23,'Source',sm,mut)+'<a href="'+escapeHTML(F.url)+'" target="_blank" rel="noopener">'+txt(b,t+23,'SEC  ·  Form '+escapeHTML(F.form||'10-Q'),sz,gold,550,'end')+'</a>'+txt(a,t+49,'Quarter ended',sm,mut)+num(b,t+49,escapeHTML(F.ended||F.period.split(' vs ')[0].replace('Quarter ended ','')),sz,pale,400)
 }
 if(id===3){
 direction='x'
 s+=h('LensScore',example+'  ·  '+escapeHTML(score.group))
 const x=m?87:182,y=m?146:185,r=m?67:87
 for(let i=0;i<100;i++){
 let t=(i*2.8-139)*Math.PI/180,at=d=>[x+d*Math.sin(t),y-d*Math.cos(t)]
 s+=rule(...at(r-(i%5?7:12)),...at(r),i<score.score*10?gold:'#454a51',m?2:2.65)
 }
 s+=num(x,y+(m?10:15),f1(score.score),m?42:57,fg,600,'middle',-1.8)+num(x,y+(m?30:41),'out of 10',sz,mut,400,'middle')
 let xx=m?184:365
 s+=txt(xx,y-30,'Industry rank',sm,mut,500)+num(xx,y+5,'#'+score.rank+' of '+score.peers,m?28:38,fg,600,'start',-.9)+txt(xx,y+30,score.group+' companies',sz,mut,450)
 let top=m?228:298,step=m?42:49
 s+=txt(a,top,'Grade',sm,mut)+txt(a+(m?54:90),top,'Category',sm,mut)+txt(b,top,'Peers beaten',sm,mut,500,'end')
 const ex=(k,label,inner)=>'<a href="/research/'+encodeURIComponent(C.ticker)+'" data-explain="'+escapeHTML(C.ticker)+'" data-ek="'+k+'" data-cta="explain_'+k+'" aria-label="'+escapeHTML(label)+': how it is worked out">'+inner+'</a>'
 s+=ex('score','LensScore '+f1(score.score),box(x-r-6,y-r-6,2*r+12,2*r+12,r,'transparent'))
 score.grades.forEach(({key,grade,name:label,beatsPct:v},i)=>{
 let cy=top+step*(i+1)-2,tx=a+w*(m?.54:.49),tw=b-tx-(m?41:66)
 s+=rule(a,cy-step*.59,b,cy-step*.59,'#2c3035')
 s+=ex(key||['value','growth','profitability','health','momentum'][i],label+' '+grade,box(a-6,cy-step*.59,w+12,step,6,'transparent')+box(a,cy-(m?19:22),m?35:45,m?28:33,7,'#2b271e')+txt(a+(m?17.5:22.5),cy+1,String(grade).replace('-','\u2212'),sz+2,soft,650,'middle')+txt(a+(m?54:90),cy,label,sz,pale,500,'start',false,-.18)+box(tx,cy-8,tw,6,3,'#34373d')+num(b,cy,v+'%',sz,fg,500))
 o+=box(tx,cy-8,tw*v/100,6,3,gold)
 })
 }
 const descriptions=[
   'Projection Lab example for '+example+', from $'+C.price.toFixed(2)+' today: '+P.cases.map(c=>c.name+' case $'+c.price2031+' in '+(P.endYear||'')+', '+f1(c.perYearPct)+'% a year').join('; ')+'. Example settings.',
   example+' daily candles, $'+C.price+' on '+date(C.asOf)+', with moving averages, RSI and MACD.',
   '',
   'LensScore '+f1(score.score)+' out of 10, number '+score.rank+' of '+score.peers+' '+escapeHTML(score.group)+' companies. '+score.grades.map(g=>g.name+' '+g.grade).join(', ')
 ]
 const part=id===2||id===3?'':' role="img" aria-label="'+escapeHTML(descriptions[id])+'"'
 return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 '+W+' '+H+'" font-family="Inter"'+part+'>'+s+'<g pointer-events="none">'+o+'</g></svg>'
}
 const levels=[...new Set(lessons.map(l=>l.level))]
 const one=byId(1),ten=byId(10)
 const shortTen='P/E and other multiples'
 const ey=100/C.pe
 const answers=[f1(C.pe)+'%',f1(ey)+'%',f1(ey/2)+'%'],RIGHT=1
 const quizResult='The earnings yield is the P/E turned upside down: 1 \u00f7 '+f1(C.pe)+' = '+f1(ey)+"%. It's the profit you buy with each dollar of share price."
 let selected=-1
 function academy(){
  let path=levels.map((group,i)=>{
    const set=lessons.filter(l=>l.level===group)
    return '<li><a href="'+set[0].url+'"><span class="step num">'+(i+1)+'</span>'+escapeHTML(group.split(' · ')[1])+'<em>'+money(set.length)+' lessons</em></a></li>'
  }).join('')
  return '<div class="syllabus"><div class="course"><h3>Lesson plans</h3><ol>'+path+'</ol></div><div class="try"><a class="lesson" href="'+one.url+'"><b>Lesson '+money(one.n)+'</b><span>'+escapeHTML(one.title)+' · <span class="time">'+money(one.minutes)+' min</span></span></a><div class="quiz"><h3>Quick quiz</h3><p>'+metric(company+" trades at "+f1(C.pe)+" times its last 12 months' earnings. What is its earnings yield?")+'</p><div class="answers">'+answers.map((v,i)=>'<button data-answer="'+i+'" type="button">'+v+'</button>').join('')+'</div><div class="answer" role="status"></div></div></div></div>'
 }
 function markAnswer(){
   if(selected<0)return
   for(let quiz of all('.quiz')){
    let correct=selected===RIGHT
    quiz.classList.add('answered')
    quiz.querySelectorAll('button').forEach((b,i)=>{
      b.classList.toggle('right',i===RIGHT)
      b.classList.toggle('wrong',!correct&&i===selected)
      b.setAttribute('aria-pressed',i===selected)
    })
    quiz.querySelector('.answer').innerHTML='<b class="'+(correct?'up':'down')+'">'+(correct?'Correct.':'The answer is '+answers[RIGHT]+'.')+'</b> '+metric(quizResult)+' <a href="'+ten.url+'" data-cta="lesson10" title="'+escapeHTML(ten.title)+'">Lesson '+money(ten.n)+' · '+shortTen+' →</a>'
   }
 }
 document.addEventListener('click',ev=>{
   let b=ev.target.closest('[data-answer]')
   if(!b)return
   selected=Number(b.dataset.answer);markAnswer()
 })
// Optical distortion at the first focus. The map encodes displacement only.
// The content is an SVG <use> of the actual projection, including all text.
const refracted=document.createElement('div')
refracted.className='refraction'
refracted.setAttribute('aria-hidden','true')
$('.glass').before(refracted)
function prepareOptics(){
 const {W,H,tall,S,R,cx,cy}=L
 const rr=Math.min(R,S*W*(L.mobile?.299:.19),S*H*.258)
 const n=128,grid=document.createElement('canvas')
 grid.width=grid.height=n
 const ctx=grid.getContext('2d'),field=ctx.createImageData(n,n)
 for(let j=0;j<n;j++)for(let i=0;i<n;i++){
  let x=(i+.5)*2/n-1,y=(j+.5)*2/n-1,t=clamp((Math.hypot(x,y)-.48)/.52)
  let k=(j*n+i)*4,g=(.52*t*t+.48*t**6)*126
  field.data[k]=127.5+x*g
  field.data[k+1]=127.5+y*g*.878
  field.data[k+3]=255
 }
 ctx.putImageData(field,0,0)
 const map=grid.toDataURL()
 const colors=[.076,.087,.098].map((scale,i)=>{
   const a=[0,0,0];a[i]=1
   return '<feDisplacementMap in="SourceGraphic" in2="lens" scale="'+scale*rr*2+'" xChannelSelector="R" yChannelSelector="G"/><feColorMatrix values="'+a[0]+' 0 0 0 0 0 '+a[1]+' 0 0 0 0 0 '+a[2]+' 0 0 0 0 0 1 0" result="c'+i+'"/>'
 }).join('')
 const w=2*rr,h=w*.878
 near[0].querySelector('svg').id='projection-chart'
 dims(refracted,w,h)
 place(refracted,cx-rr,cy-h/2)
 const dx=rr-W*S*1.11*(L.mobile?.85:.865),dy=h/2-H*S*1.11*(L.mobile?.315:.35)
 refracted.innerHTML='<svg width="100%" height="100%" viewBox="0 0 '+w+' '+h+'" xmlns="http://www.w3.org/2000/svg"><defs><filter id="bend" x="0" y="0" width="'+w+'" height="'+h+'" filterUnits="userSpaceOnUse" color-interpolation-filters="sRGB"><feImage href="'+map+'" x="0" y="0" width="'+w+'" height="'+h+'" preserveAspectRatio="none"/><feOffset result="lens"/>'+colors+'<feBlend mode="screen" in="c0" in2="c1"/><feBlend mode="screen" in2="c2"/></filter></defs><g filter="url(#bend)"><rect width="100%" height="100%" fill="#101113"/><g transform="translate('+dx+' '+dy+') scale('+S*1.11+')"><rect width="'+W+'" height="'+H+'" fill="#141619"/><use href="#projection-chart" width="'+W+'" height="'+H+'"/></g></g></svg>'
}
// The near and far layers use the same live layout and camera path.
// A scaled circular aperture and its inverse keep the focus layer continuous.
const stage=$('#stage'),story=$('#story'),glass=$('.glass'),back=$('#back'),tray=$('.tray'),optic=$('.optic'),shade=$('.shade'),hero=$('.hero'),tabs=$('.tabs'),cue=$('.cue'),buttons=all('.tabs button'),body=document.body
const stops=[.76,1.69,2.62,3.55,4.48],hold=.51
const clamp=t=>Math.max(0,Math.min(1,t)),mix=(a,b,t)=>a+(b-a)*t
const ease=(v,a,b)=>{let t=clamp((v-a)/(b-a));return t*t*(3-2*t)}
function place(e,x,y,k=1){
 const v='translate3d('+x.toFixed(3)+'px,'+y.toFixed(3)+'px,0) scale('+k.toFixed(6)+')'
 if(e.style.transform!==v)e.style.transform=v
}
function alpha(el,n){const s=String(+clamp(n).toFixed(4));if(el.style.opacity!==s)el.style.opacity=s}
function live(el,ok){if(el.inert===ok)el.inert=!ok}
function dims(e,w,h){e.style.width=w+'px';e.style.height=h+'px'}
const dimsOf=(el)=>el.offsetTop+el.offsetHeight
let L=null,raf=0,current=0,prior=0,lastSize='',near=[],far=[]
function layout(){
 const w=document.documentElement.clientWidth,h=stage.clientHeight
 const tall=w/h<1.09||w<760&&h>w*.93, mobile=tall&&(w<630||h/w>1.6)
 const size=w+'/'+h
 if(lastSize===size)return
 lastSize=size
 body.classList.toggle('tall',tall)
 const flat=motion.matches||h<480||h<605&&tall
 if(L&&flat){location.reload();return}
 body.classList.toggle('still',flat)
 const W=mobile?348:744,H=mobile?474:584
 const create=i=>{
  const div=document.createElement('div')
  div.className='card'+(i===4?' academy':'')
  div.style.aspectRatio=W+'/'+H
  div.innerHTML=i===4?academy():panel(mobile,ORDER[i])
  return div
 }
 if(flat){
  hero.after(glass);back.remove();optic.remove();shade.remove()
  details.forEach((c,i)=>c.after(create(i)))
  markAnswer()
  return
 }
 const nav=0
 const ceil=tall?Math.max(...details.map(dimsOf))+Math.min(19,h*.023):nav+10
 const bottom=tabs.offsetTop-(tall?10:15)
 const maxW=tall?Math.min(w-28,mobile?520:770):Math.min(w*.529,1120)
 const S=Math.floor(Math.min(maxW,(bottom-ceil)*W/H))/W
 const cx=tall?w*.5:w-Math.max(w*.053,(w-1510)/2)-maxW/2
 const cy=(ceil+bottom)/2
 const heroEnd=dimsOf(hero)
 let R=tall?Math.min(w*.359,(h-heroEnd)*.323):Math.min(w*.118,h*.21)
 let gx=tall?w*.47:Math.min(.671*w,cx-.006*w),gy=tall?heroEnd+(h-heroEnd)*.426:h*.478
 // On wide, short screens the glass could reach the headline: keep its rim
 // (about 1.16 R from the centre) clear of the hero text.
 if(!tall){
  const rg=document.createRange();rg.selectNodeContents(hero.querySelector('h1'))
  const textRight=Math.max(rg.getBoundingClientRect().right,hero.querySelector('p').getBoundingClientRect().right)
  const gap=Math.max(40,w*.025)
  // Move the glass right first, as far as its handle allows; shrink it only if that is not enough.
  gx=Math.max(gx,Math.min(Math.max(textRight+gap+1.18*R,textRight+gap*.7+W*S*.4),w-1.75*R))
  R=Math.max(w*.07,Math.min(R,(gx-textRight-gap)/1.18))
 }
 const pitch=Math.round(W*S*1.055)/S
 const endR=Math.ceil(Math.hypot(W*S*.536,H*S*.62)*1.25)
 const total=5.03
 L={w,h,W,H,tall,mobile,S,cx,cy,R,gx,gy,ceil,pitch,endR,total}
 story.style.height=(h*(1+total))+'px'
 dims(optic,endR*2,endR*1.756);dims(glass,R/.2721,R/.2721);glass.sizes=Math.ceil(R/.2721)+'px'
 if(tall)shade.style.height=ceil+'px'
 else shade.style.height='100%'
 tray.replaceChildren();back.replaceChildren();near=[];far=[]
 for(let i=0;i<5;i++){
  let p=create(i);dims(p,W*S,H*S)
  place(p,i*pitch*S,0)
  near.push(p);tray.append(p)
  let q=p.cloneNode(true);far.push(q);back.append(q)
 }
 markAnswer()
 prepareOptics()
 current=Math.max(0,scrollY/h);frame(current)
}
function frame(t){
 if(!L)return
 const {w,h,W,H,S,R,cx,cy,gx,gy,tall,pitch,endR}=L
 let i=0;while(i<4&&t>=stops[i+1])i++
 // The chart is under the glass from the first frame, so the hero shows the product.
 const initial=t<stops[0],arrive=1,f=t-stops[i]-hold
 let pan=0,open=1
 if(initial)open=ease(t,.48,.76)
 else if(i<4&&f>0){
  pan=ease(f,.08,.336)
  open=1-ease(f,0,.148)+ease(f,.277,.42)
 }
 const position=i+pan,transition=ease(pan,.39,.61)
 const start=ease(t,.16,.335)
 const travelR=Math.min(R,S*W*(L.mobile?.299:.19),S*H*.258)
 const rx=mix(R,travelR,ease(t,.18,.335))
 const r=rx*Math.pow(endR/rx,open)
 const factor=r/R
 const x=mix(gx,cx,start)+Math.sin(pan*Math.PI)*travelR*.34
 const y=mix(gy,cy,start)

 const k=S*mix(mix(1.5,1.3,start),1,open)+S*.035*Math.sin(open*Math.PI)
 const targets=[L.mobile?.315:.35,.392,.497,.464,.50]
 const firstFocus=(1-ease(t,.48,.71))*ease(t,.12,.335)
 const ax=W/2+position*pitch+firstFocus*W*(L.mobile?.35:.365)
 const ay=H*mix(mix(targets[i],targets[Math.min(i+1,4)],pan),.5,open)-(1-arrive)*R*1.58/k
 const aperture=r/L.endR
 let left=x-r,top=y-r*.878
 if(open===1){
   left+=Math.round(x-W*S/2)-(x-W*S/2)
   top+=Math.round(y-H*S/2)-(y-H*S/2)
 }
 place(optic,left,top,aperture)
 place(tray,L.endR-ax*k/aperture,L.endR*.878-ay*k/aperture,k/S/aperture)
 // In the hero the page under the glass is shown larger, so it reads as a real page around the lens.
 // It shrinks to the overview size only while hidden behind the open lens, so it never zooms out on screen.
 const small=S*mix(L.tall?.6:.8,.52,ease(t,.8,1.2))
 place(back,x-ax*small,y-ay*small,small/S)
 place(glass,x-.377*r/.2721,y-.395*r/.2721,factor)
 alpha(refracted,ease(t,.335,.365)*(1-ease(t,.44,.48)))
 alpha(glass,1-ease(open,.42,.74))
 alpha(tray,1);alpha(back,mix(.72,1,start)*(1-ease(open,.04,.66)))
 alpha(shade,start)
 // Keep a caption attached to both the close-up and the travelling lens.
 const intro=t<.165?1-.58*ease(t,.088,.165):0
 const caption=(el,a,offset)=>{
  alpha(el,a);live(el,a>.5)
  const tr='translate3d(0,calc('+(tall?'0%':'-50%')+' + '+offset.toFixed(2)+'px),0)'
  if(el.style.transform!==tr)el.style.transform=tr
 }
 caption(hero,intro,(intro-1)*15)
 for(let j=0;j<5;j++){
  const value=(j===i?transition<.5?1-.9*transition:0:j===i+1?transition>=.5?.1+.9*transition:0:0)*(t>=.165?.42+.58*ease(t,.165,.25):0)
  caption(details[j],value,(value-1)*(j===i&&t>.4?11:-11))
  alpha(near[j],(1-ease(Math.abs(position-j),.81,1.05))*(j===Math.round(position)?1:1-ease(open,0,.3)))
  // Neighbouring panels stay quiet, so the travelling lens reads as one object over one page.
  const dj=Math.abs(position-j)
  alpha(far[j],(1-.7*ease(dj,.2,.85))*(1-ease(dj,1.37,1.81)))
  live(near[j],value>.5&&open>.8)
  alpha(buttons[j].firstElementChild,value)
  alpha(buttons[j].lastElementChild,value)
 }
 alpha(tabs,start);live(tabs,start>.6)
}
function tick(time){
 let dest=Math.min(L.total,Math.max(0,scrollY/L.h))
 const dt=Math.min(80,Math.max(6,time-prior||16))
 const d=dest-current
 current+=(1-Math.exp(-dt/22))*d
 if(Math.abs(d)<.00025||Math.abs(d)>.87)current=dest
 frame(current);prior=time
 raf=current!==dest?requestAnimationFrame(tick):0
}
function sync(){if(!raf&&L){prior=performance.now()-16;raf=requestAnimationFrame(tick)}}
function jump(i){scrollTo({top:L.h*(stops[i]+.22),behavior:'smooth'})}
buttons.forEach((b,i)=>{
 b.innerHTML+='<span aria-hidden="true">'+b.textContent+'</span><i></i>'
 b.addEventListener('click',()=>jump(i))
})
cue.addEventListener('click',()=>jump(0))
layout()
if(!L&&!motion.matches){
 addEventListener('resize',()=>{
   const w=innerWidth,h=innerHeight
   if(h>=605||h>=480&&w/h>=1.09)location.reload()
 })
}
if(L){
 // The jump tabs leave with the tour, so they never sit under the top bar.
 new IntersectionObserver(es=>es.forEach(e=>body.classList.toggle('tour-done',e.intersectionRatio>.35)),{threshold:[0,.35,.6]}).observe($('#end'))
 addEventListener('scroll',sync,{passive:true})
 new ResizeObserver(()=>{layout();sync()}).observe(stage)
 document.fonts.ready.then(()=>{lastSize='';layout();sync()})
}
motion.addEventListener('change',()=>location.reload())
}
start()
