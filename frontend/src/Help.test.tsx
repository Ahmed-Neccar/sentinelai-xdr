import {it,expect,afterEach,vi} from 'vitest'
import {cleanup,render,screen,fireEvent} from '@testing-library/react'
import {Help} from './Help'
afterEach(()=>{cleanup();vi.restoreAllMocks()})
function openHelp(){fireEvent.click(screen.getByTitle('Yardım'))}
function setup(){
 render(<Help tr error="test@example.invalid 192.0.2.4"/>)
 openHelp()
}
it('C3-25 requires consent, omits raw errors and resets on edit',()=>{
 setup()
 const create=screen.getByText('Talep oluştur') as HTMLButtonElement
 expect(create.disabled).toBe(true)
 fireEvent.click(screen.getByRole('checkbox'))
 fireEvent.click(create)
 const link=screen.getByText('Yerel talebi indir')
 expect(JSON.parse(decodeURIComponent(link.getAttribute('href')!.split(',')[1]))).toEqual({version:'1.0',topic:'Kurulum',error:'[MASKELENDİ]'})
 fireEvent.change(screen.getByLabelText('Konu'),{target:{value:'Eksik veri'}})
 expect(create.disabled).toBe(true)
 expect(screen.queryByText('Yerel talebi indir')).toBeNull()
 screen.getByText('1.0 sürüm notları')
})
it('C3-26 provides three guides and captioned manual playback',()=>{
 setup()
 for(const title of [/Kurulum •/,/Yönetici •/,/Analist •/])screen.getByText(title)
 const video=document.querySelector('video')!
 expect(video.controls&&!video.autoplay).toBe(true)
 expect(video.querySelector('track')?.getAttribute('src')).toBe('/lesson.vtt')
})
it.each(['Yönetici','Analist'])('C3-27 simulated %s',role=>{
 setup()
 fireEvent.change(screen.getByLabelText('Rol'),{target:{value:role}})
 const clock=vi.spyOn(performance,'now').mockReturnValue(0)
 fireEvent.click(screen.getByText('Başlat'))
 openHelp()
 clock.mockReturnValue(3000)
 openHelp()
 fireEvent.change(screen.getByLabelText('Erişilebilirlik'),{target:{value:'Odak'}})
 fireEvent.click(screen.getByText('Tamamlanamadı'))
 screen.getByText(role+' · 3.000 ms · Başarısız · Odak')
 fireEvent.click(screen.getByText('Başlat'))
 clock.mockReturnValue(5000)
 fireEvent.click(screen.getByText('Tamamlandı'))
 screen.getByText(role+' · 2.000 ms · Başarılı · Denenmedi')
})


it('keeps trial evidence when switching languages and restores focus on Escape',()=>{
 const view=render(<Help tr={false} error=""/>)
 const trigger=screen.getByRole('button',{name:'Help'})
 fireEvent.click(trigger)
 fireEvent.click(screen.getByText('First-use trial'))
 fireEvent.change(screen.getByLabelText('Role'),{target:{value:'Analyst'}})
 const clock=vi.spyOn(performance,'now').mockReturnValue(10)
 fireEvent.click(screen.getByText('Start'))
 fireEvent.change(screen.getByLabelText('Accessibility'),{target:{value:'Zoom'}})
 clock.mockReturnValue(1244)
 fireEvent.click(screen.getByText('Unable to complete'))
 screen.getByText('Analyst · 1,234 ms · Failure · Zoom')
 const close=screen.getByText('Close')
 close.focus()
 fireEvent.keyDown(close,{key:'Escape'})
 expect(document.activeElement).toBe(trigger)
 expect(trigger.getAttribute('aria-expanded')).toBe('false')
 view.rerender(<Help tr error=""/>)
 openHelp()
 screen.getByText('Analist · 1.234 ms · Başarısız · Yakınlaştırma')
})
