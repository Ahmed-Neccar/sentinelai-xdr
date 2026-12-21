import {it,expect,vi,afterEach} from 'vitest'
import {render,cleanup,screen,fireEvent} from '@testing-library/react'
import {localDate} from './format'
import App from './App'
import {SECTIONS,hashForSection} from './app/router'
import {translate} from './i18n'
import {failureMessage,setHttpLanguage} from './services/http'

afterEach(()=>{cleanup();vi.unstubAllGlobals();localStorage.clear();setHttpLanguage('en')})
it.each(['tr','en'] as const)('localizes HTTP failures %s',lang=>{
 setHttpLanguage(lang)
 expect(failureMessage(503,{})).toContain(lang==='tr'?'İstek':'Request')
})
it.each(SECTIONS.flatMap(section=>(['tr','en'] as const).flatMap(lang=>[320,640].map(width=>({section,lang,width})))))('navigation and skip focus $section $lang $width',async ({section,lang,width})=>{
 vi.stubGlobal('innerWidth',width)
 vi.stubGlobal('fetch',vi.fn(async (url)=>String(url).endsWith('/auth/refresh')?
   Response.json({access_token:'test',user:{id:'demo',email:'demo@example.invalid',roles:['administrator']}}):
   Response.json({},{status:503})))
 localStorage.setItem('sentinel-language',lang)
 window.history.replaceState(null,'',hashForSection(section))
 render(<App/>)
 const main=await screen.findByRole('main',{name:translate(section,lang)})
 expect(document.documentElement.lang).toBe(lang)
 expect(screen.getByRole('navigation',{name:lang==='tr'?'Ana menü':'Main menu'})).toBeTruthy()
 const skip=screen.getByText(lang==='tr'?'İçeriğe geç':'Skip to content')
 skip.focus()
 fireEvent.click(skip)
 expect(document.activeElement).toBe(main)
 const current=document.querySelector('[aria-current=page]')
 expect(current?.textContent).toContain(translate(section,lang))
 expect(translate(section,'tr')).not.toBe(section)
 expect(current?.getAttribute('disabled')).toBeNull()
 expect(document.querySelectorAll('[aria-current=page]').length).toBe(1)
 expect(main.tabIndex).toBe(-1)
 for(const button of screen.getByRole('navigation').querySelectorAll('button')){
  expect(button.tabIndex).toBe(0)
  expect((button.getAttribute('aria-label')||button.textContent||'').trim()).toBeTruthy()
 }
})

it('localizes validation failures while retaining the field',()=>{
 setHttpLanguage('tr')
 expect(failureMessage(422,{error:{message:'Invalid',details:{fields:[{location:'email',message:'Required'}]}}})).toBe('Girilen bilgileri kontrol edin — email')
})

it.each(['TR-tr','en-US'])('formats zone rollover and invalid zone fallback %s',lang=>{
 const iso='2026-12-31T22:00:00Z'
 expect(localDate(iso,lang,'Europe/Istanbul')).toContain('2027')
 expect(localDate(iso,lang,'Invalid/Zone')).toBe(localDate(iso,lang,'UTC'))
 expect(localDate(iso,lang,'UTC')).toContain('2026')
 expect(localDate('invalid',lang)).toBe('—')
})
