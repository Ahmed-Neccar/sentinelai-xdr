import {useId,useRef,useState} from 'react'
import {CircleHelp} from 'lucide-react'

export function Help({tr,error}:{tr:boolean,error:string}){
 const [open,toggle]=useState(false)
 const trigger=useRef<HTMLButtonElement>(null)
 function close(){
  toggle(false)
  trigger.current?.focus()
 }
 const title=tr?'Yardım':'Help'
 return <>
  <button ref={trigger} aria-label={title} title={title} aria-expanded={open} onClick={()=>toggle(!open)}><CircleHelp size={17}/></button>
  <section onKeyDown={e=>{
   if(e.key==='Escape'){e.stopPropagation();close()}
  }} hidden={!open} aria-label={title} lang={tr?'tr':'en'} style={{boxSizing:'border-box',position:'fixed',right:'3vw',top:'10vh',zIndex:1000,width:'min(94vw,34rem)',maxHeight:'80vh',overflow:'auto',overflowWrap:'anywhere',padding:20,background:'Canvas',color:'CanvasText',boxShadow:'0 4px 24px #0005',whiteSpace:'normal'}}>
   <button lang={tr?'tr':'en'} onClick={close}>{tr?'Kapat':'Close'}</button>
   {tr?<><h2>Bilgi bankası</h2>
   <details><summary>Kurulum • yerel laboratuvar</summary>
    <p>Docker Compose v2 ve 4 GB boş bellek hazırlayın. Yeni kurulumda .env.example dosyasını .env olarak kopyalayın. DEPLOYMENT.md bölüm 3 uyarınca tüm örnek sırları değiştirin ve iki ayrı şifreleme anahtarı üretin.</p>
    <p>Yalıtılmış kurulumda proje kökünden <code>docker compose up --build -d</code> çalıştırın. <code>docker compose ps</code> ile hizmetleri doğrulayın. 127.0.0.1:8080 adresinde default kurumunu ve ilk yönetici hesabını kullanın.</p>
   </details>
   <details><summary>Yönetici • ilk kontrol</summary>Ayarlar bölümünde dili seçin. Genel bakışta Başlarken adımlarını açın. Saat dilimini ve pano verisini kontrol edin. Veri yoksa Sensörler bölümünde son bağlantı saatine bakın. Bu saat tek başına veri akışını doğrulamaz.</details>
   <details><summary>Analist • bulgu inceleme</summary>Tespitler listesinden örnek bulguyu açın. Olaylar bölümünde aynı cihaz ve zamanı filtreleyin. Vakalar bölümünde bağlı bulguyu ve sorumluyu kontrol edin. Tek bir sinyali ihlal kanıtı saymayın.</details>
   <details><summary>Eğitim videosu • 24 sn • sessiz</summary>
    <video controls preload="none" style={{width:'100%'}} src="/lesson.mp4"><track default={tr} kind="captions" srcLang="tr" label="Türkçe" src="/lesson.vtt"/><track default={!tr} kind="captions" srcLang="en" label="English" src="/lesson.en.vtt"/></video>
   </details>
   <details><summary>1.0 sürüm notları</summary>Başlangıç turu, yerel destek dosyası ve altyazılı eğitim eklendi. Destek dosyaları otomatik gönderilmez.</details>
   </>:<>
    <h2>Knowledge base</h2>
    <details><summary>Setup • local lab</summary>
     <p>Prepare Docker Compose v2 and 4 GB of free memory. For a fresh install copy .env.example to .env. Replace all sample secrets and generate two separate encryption keys following DEPLOYMENT.md section 3.</p>
     <p>In the isolated lab run <code>docker compose up --build -d</code> from the project root. Check services with <code>docker compose ps</code>. Use the default organization and initial administrator account at 127.0.0.1:8080.</p>
    </details>
    <details><summary>Administrator • first check</summary>Choose a language in Settings and open Getting started in Overview. Check the time zone and dashboard data. If data is missing, check last contact in Sensors. Contact alone does not confirm data flow.</details>
    <details><summary>Analyst • sample investigation</summary>Open a sample detection. Filter Events by device and time. Check the linked finding and owner in Cases. A single signal cannot establish a breach.</details>
    <details><summary>Training video • 24 seconds • silent • English and Turkish captions</summary>
     <video controls preload="none" style={{width:'100%'}} src="/lesson.mp4"><track default={tr} kind="captions" srcLang="tr" label="Türkçe" src="/lesson.vtt"/><track default={!tr} kind="captions" srcLang="en" label="English" src="/lesson.en.vtt"/></video>
    </details>
    <details><summary>Release notes 1.0</summary>Added an introductory tour, local support reports and captioned training. Reports are never sent automatically.</details>
   </>}
   {open&&<Ticket tr={tr} key={String(tr)+Boolean(error)} error={error}/>}
  <Trial tr={tr}/></section>
 </>
}

export function Ticket({error,tr=true}:{error:string,tr?:boolean}){
 const [topic,select]=useState(tr?'Kurulum':'Setup')
 const [consent,approve]=useState(false)
 const [ready,prepare]=useState(false)
 const report={version:'1.0',topic,error:error?(tr?'[MASKELENDİ]':'[REDACTED]'):(tr?'Yok':'None')}
 const body=JSON.stringify(report,null,2)
 const hintId=useId()
 const filename='destek.json'
 const showLink=ready&&consent
 return <fieldset><legend>{tr?'Yerel destek paketi':'Local support package'}</legend>
  <label>{tr?'Konu':'Topic'} <select value={topic} onChange={e=>{select(e.target.value);approve(false);prepare(false)}}>
   {(tr?['Kurulum','Giriş sorunu','Eksik veri','Ekran hatası']:['Setup','Sign-in problem','Missing data','Display error']).map(x=><option key={x}>{x}</option>)}
  </select></label>
  <p>{tr?'Yalnız bu alanlar dosyaya girer. Gönderim yapılmaz.':'Only these fields are included. Nothing is sent.'}</p>
  <code>{body}</code>
  <p><label><input type="checkbox" checked={consent} onChange={e=>{approve(e.target.checked);prepare(false)}}/> {tr?'Maskelenmiş raporu onaylıyorum':'I approve the redacted report'}</label></p>
  <button type="button" disabled={!consent} onClick={()=>prepare(true)}>{tr?'İndirme bağlantısını hazırla':'Prepare download link'}</button>
  <div role="status" aria-atomic="true">
   {showLink&&(tr?'Bağlantı hazır. Destek talebi gönderilmedi.':'Link ready. No support request was sent.')}
  </div>
  {showLink&&<>
   <a download={filename} href={'data:application/json;charset=utf-8,'+encodeURIComponent(body)} aria-describedby={hintId}>
    {tr?'Destek paketini indir (JSON)':'Download support package (JSON)'}
   </a>
   <p id={hintId}><code>{filename}</code> · {tr
    ?'Dosyayı bulamıyorsanız tarayıcınızın indirmeler listesini kontrol edin. İndirme başarısız olduysa bağlantıyı yeniden deneyin.'
    :'If you can’t find the file, check your browser’s downloads list. If the download failed, try the link again.'}</p>
  </>}
 </fieldset>
}

function Trial({tr}:{tr:boolean}){
 const [role,choose]=useState(0)
 const [start,setStart]=useState<number>()
 const [results,record]=useState<{role:number,ms:number,success:boolean,access:number}[]>([])
 const [access,setAccess]=useState(0)
 const roles=tr?['Yönetici','Analist']:['Administrator','Analyst']
 const barriers=tr?['Denenmedi','Engel yok','Klavye','Ekran okuyucu','Odak','Yakınlaştırma','Mobil']:
  ['Untested','None','Keyboard','Screen reader','Focus','Zoom','Mobile']
 const tasks=tr?['Ayarlar ekranında dil seçiciyi bulun.','Tespitlerde ilk örnek bulguyu açıp olay saatini okuyun.']:
  ['Find the language selector in Settings.','Open the first sample detection and read the event time.']
 function finish(success:boolean){
  if(start===undefined)return
  const ms=Math.round(performance.now()-start)
  record(previous=>[...previous,{role,ms,success,access}])
  setStart(undefined)
  setAccess(0)
 }
 return <details lang={tr?'tr':'en'}><summary>{tr?'İlk kullanım denemesi':'First-use trial'}</summary>
  <p>{tr?'Gönüllü ilk kullanıcıyla yalnız örnek veride deneyin. Başlatın, yardımı kapatın ve görevi tamamlayınca tekrar açın. Tab ile odak görünürlüğünü ve ekran okuyucu etiketlerini kontrol edin. Sonuçlar yalnız bu oturumda kalır.':
   'Use only sample data with a first-time volunteer. Start, close Help and reopen it after the task. Check visible Tab focus and screen reader labels. Results stay in this session.'}</p>
  <label>{tr?'Rol':'Role'} <select disabled={start!==undefined} value={roles[role]} onChange={e=>choose(e.target.selectedIndex)}>{roles.map(x=><option key={x}>{x}</option>)}</select></label>
  <p>{tasks[role]}</p>
  {start===undefined?<button onClick={()=>setStart(performance.now())}>{tr?'Başlat':'Start'}</button>:<>
   <label>{tr?'Erişilebilirlik':'Accessibility'} <select value={barriers[access]} onChange={e=>setAccess(e.target.selectedIndex)}>{barriers.map(x=><option key={x}>{x}</option>)}</select></label>
   <button onClick={()=>finish(true)}>{tr?'Tamamlandı':'Completed'}</button>
   <button onClick={()=>finish(false)}>{tr?'Tamamlanamadı':'Unable to complete'}</button>
  </>}
  <ol aria-live="polite">{results.map((x,i)=><li key={i}>{[roles[x.role],x.ms.toLocaleString(tr?'tr-TR':'en-US')+' ms',x.success?(tr?'Başarılı':'Success'):(tr?'Başarısız':'Failure'),barriers[x.access]].join(' · ')}</li>)}</ol>
 </details>
}
