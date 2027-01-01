import {useState} from 'react'

export function safeCell(value:unknown){
  let text:string
  try { text=value!=null && typeof value==='object' ? JSON.stringify(value)??'' : String(value??'') }
  catch { text='[Unserializable value]' }
  const s=text.replace(/[\u0000-\u001f]/g,' ')
  // Classify compatibility characters and invisible prefixes without rewriting evidence text.
  const classified=s.normalize('NFKC').replace(/^[\s\p{Cf}]*/u,'')
  return /^[=+@-]/.test(classified)?"'"+s:s
}

export function sheet(rows:string[][],excel:boolean){
  const data=rows.map(row=>row.map(safeCell))
  if(!excel)return '\ufeff'+data.map(row=>row.map(s=>'"'+s.replace(/"/g,'""')+'"').join(',')).join('\r\n')
  const xml=(s:string)=>s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
  return '<?xml version="1.0"?><?mso-application progid="Excel.Sheet"?><Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet"><Worksheet ss:Name="Sentinel"><Table>'+
    data.map(row=>'<Row>'+row.map(s=>'<Cell><Data ss:Type="String">'+xml(s)+'</Data></Cell>').join('')+'</Row>').join('')+'</Table></Worksheet></Workbook>'
}

export function report(rows:string[][],format:string){
  if(format==='PDF'){
    const frame=document.createElement('iframe')
    frame.style.position='fixed'
    frame.style.width='1px'
    document.body.append(frame)
    const win=frame.contentWindow!
    win.document.title='SentinelAI'
    const table=win.document.createElement('table')
    win.document.body.append(table)
    for(const row of rows){
      const line=table.insertRow()
      for(const value of row){
        const cell=line.insertCell()
        cell.style.cssText='padding:6px;border:1px solid gray;overflow-wrap:anywhere'
        cell.textContent=value
      }
    }
    win.onafterprint=()=>frame.remove()
    win.print()
    return
  }
  const excel=format==='Excel'
  const a=document.createElement('a')
  a.href=URL.createObjectURL(new Blob([sheet(rows,excel)],{type:excel?'application/vnd.ms-excel':'text/csv;charset=utf-8'}))
  a.download='SentinelAI.'+(excel?'xml':'csv')
  a.click()
  setTimeout(()=>URL.revokeObjectURL(a.href),1000)
}

export function AccountLab({tr,roles}:{tr:boolean,roles:string[]}){
  const [paid,setPaid]=useState(false)
  const [question,ask]=useState('')
  const [vote,setVote]=useState('')
  const l=(en:string,turkish:string)=>tr?turkish:en
  const devices=paid?['LAB-A','LAB-B','LAB-C']:['LAB-A']
  const rows=[
    [l('Customer','Müşteri'),paid?'Lab B':'Lab A'],
    [l('Package','Paket'),paid?'Pro':'Demo/Free'],
    [l('License','Lisans'),paid?'LAB-02':'LAB-01'],
    [l('Trial','Deneme'),paid?l('Ended','Bitti'):l('7 days left','7 gün kaldı')],
    [l('Subscription','Abonelik'),paid?l('Monthly','Aylık'):l('Trial','Deneme')],
    [l('Device usage','Cihaz kullanımı'),devices.length+' / '+(paid?25:2),devices.join(', ')],
    [l('Retention policy','Saklama politikası'),(paid?30:7)+' '+l('days','gün')],
    [l('AI policy','AI politikası'),paid?l('Enabled','Etkin'):l('Disabled','Kapalı')],
    [l('Webhook policy','Webhook politikası'),paid?l('Enabled','Etkin'):l('Disabled','Kapalı')]
  ]
  const index=/device|cihaz/i.test(question)?5:/trial|deneme/i.test(question)?3:/plan|paket/i.test(question)?1:-1
  if(!roles.includes('administrator'))return null
  function reset(q=''){ask(q);setVote('')}
  return <details className="panel" style={{padding:16,overflowWrap:'anywhere'}}>
    <summary>{l('Customer accounts · simulation','Müşteri hesapları · simülasyon')}</summary>
    <select aria-label={rows[0][0]} value={Number(paid)} onChange={e=>{setPaid(e.target.value==='1');reset()}}>
      <option value="0">Lab A</option><option value="1">Lab B</option>
    </select>
    {rows.map(([label,...values],i)=><p key={label} id={'account-row-'+i} tabIndex={-1}><b>{label}</b> · {values.join(' · ')}</p>)}
    {['CSV','Excel','PDF'].map(f=><button className="secondary" key={f} onClick={()=>report([[l('Simulation only','Yalnızca simülasyon')],...rows],f)}>{f==='PDF'?l('Print / Save PDF','Yazdır / PDF kaydet'):f}</button>)}
    <h3>{l('Account lookup · local simulation','Hesap sorgusu · yerel simülasyon')}</h3>
    <form onSubmit={e=>{e.preventDefault();reset(String(new FormData(e.currentTarget).get('q')).trim())}}>
      <label>{l('Ask about devices, trial or plan','Cihaz, deneme veya paket hakkında sor')} <input name="q" required maxLength={200}/></label>
      <button className="secondary">{l('Ask','Sor')}</button>
    </form>
    {question&&<div aria-live="polite">
      {index<0?l('Insufficient evidence','Yetersiz kanıt'):<><a href={'#account-row-'+index} onClick={e=>{e.preventDefault();document.getElementById('account-row-'+index)?.focus()}}>{rows[index].join(' · ')}</a> {l('Only simulated records available','Yalnızca simülasyon kayıtları mevcut')}</>}
      {['+','-'].map((v,i)=><button key={v} aria-pressed={vote===v} onClick={()=>setVote(v)}>{i?l('Incorrect','Hatalı'):l('Helpful','Yararlı')}</button>)}
      {vote&&l('Feedback recorded for this answer','Bu yanıt için geri bildirim alındı')}
    </div>}
  </details>
}
