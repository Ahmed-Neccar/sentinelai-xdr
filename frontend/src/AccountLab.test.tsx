import {it,expect,afterEach,vi} from 'vitest'
import {cleanup,render,fireEvent,screen} from '@testing-library/react'
import {AccountLab,sheet,report} from './AccountLab'
afterEach(()=>{cleanup();vi.restoreAllMocks()})
function open(tr=false){
 render(<AccountLab roles={['administrator']} tr={tr}/>)
 fireEvent.click(screen.getByText(/simulation|simülasyon/,{selector:'summary'}))
}
it('C3-22 changes customer and quota',()=>{
 open()
 expect(screen.getByText(/1 \/ 2/)).toBeTruthy()
 expect(screen.getByText(/Demo\/Free/)).toBeTruthy()
 expect(screen.getByText('Retention policy').closest('p')?.textContent).toContain('7 days')
 expect(screen.getByText('AI policy').closest('p')?.textContent).toContain('Disabled')
 expect(screen.getByText('Webhook policy').closest('p')?.textContent).toContain('Disabled')
 fireEvent.change(screen.getByRole('combobox'),{target:{value:'1'}})
 for(const value of [/3 \/ 25/,/LAB-02/,/Monthly/,/Ended/,/Pro/])expect(screen.getByText(value)).toBeTruthy()
 expect(screen.getByText('Retention policy').closest('p')?.textContent).toContain('30 days')
 expect(screen.getByText('AI policy').closest('p')?.textContent).toContain('Enabled')
 expect(screen.getByText('Webhook policy').closest('p')?.textContent).toContain('Enabled')
})
it.each([true,false])('C3-23 evidence, uncertainty and vote %s',tr=>{
 open(tr)
 function ask(q:string){
 fireEvent.change(screen.getByRole('textbox'),{target:{value:q}})
 fireEvent.click(screen.getByText(tr?'Sor':'Ask'))
 }
 ask(tr?'Kaç cihaz?':'Which devices?')
 fireEvent.click(screen.getByRole('link'))
 expect(document.activeElement?.id).toBe('account-row-5')
 fireEvent.click(screen.getByText(tr?'Yararlı':'Helpful'))
 expect(screen.getByText(/Feedback recorded|geri bildirim/)).toBeTruthy()
 ask('?')
 expect(screen.getByText(/Insufficient|Yetersiz/)).toBeTruthy()
})
it('C3-24 denies viewer and localizes reports',()=>{
 const {container}=render(<AccountLab tr roles={['viewer']}/>)
 expect(container.innerHTML).toBe('')
 open(true)
 expect(screen.getByText('Yazdır / PDF kaydet')).toBeTruthy()
 for(const excel of [true,false]){
 const result=sheet([['Müşteri','\t=1','+2','-3','@x','<&']],excel)
 for(const value of ['Müşteri',"' =1","'+2","'-3","'@x"])expect(result).toContain(value)
 if(excel)expect(new DOMParser().parseFromString(result,'application/xml').querySelectorAll('Cell')).toHaveLength(6)
 }
})
it('C3-24 isolates printable data',()=>{
 const append=document.body.append.bind(document.body)
 let output=''
 vi.spyOn(document.body,'append').mockImplementation((node)=>{
 append(node)
 const win=(node as HTMLIFrameElement).contentWindow!
 win.print=()=>{output=win.document.body.textContent!;win.dispatchEvent(new Event('afterprint'))}
 })
 report([['Müşteri','<b>']], 'PDF')
 expect(output).toBe('Müşteri<b>')
})
