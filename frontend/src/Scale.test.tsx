import {it,expect,vi,afterEach,beforeAll} from 'vitest'
import {render,screen,cleanup,fireEvent,act} from '@testing-library/react'
import {Explore} from './Explore'
let css:string
beforeAll(async()=>{
 const fs=await vi.importActual<{readFileSync:(path:string,encoding:string)=>string}>('node:fs')
 const url=await vi.importActual<{fileURLToPath:(url:string)=>string}>('node:url')
 css=fs.readFileSync(url.fileURLToPath(import.meta.url).replace(/Scale\.test\.tsx$/, 'design/prism.css'),'utf8')
})
const user={id:'local',organization_id:'test',roles:[]}
afterEach(()=>{cleanup();vi.useRealTimers()})
it('bounds rendered results and preserves stale records on failure',async()=>{
 let broken=false
 render(<Explore user={user} load={async url=>{
   if(broken)throw Error()
   return url.startsWith('/cases')?Array.from({length:2000},(_,id)=>({id,title:'item'+id})):[]
 }}/>)
 fireEvent.click(screen.getByText('Global arama'))
 const button=screen.getByText('Kaynakları yükle')
 fireEvent.click(button)
 screen.getByRole('status',{hidden:true})
 screen.getAllByText(/Yükleniyor/)
 await screen.findByText(/2000 sonuç/)
 expect(screen.getAllByText(/^cases · item/)).toHaveLength(25)
 fireEvent.click(screen.getByText('Sonraki'))
 screen.getByText('cases · item25')
 broken=true
 fireEvent.click(button)
 await screen.findByText(/Kaynak hatası.*güncel olmayabilir/)
 screen.getByText('cases · item25')
 fireEvent.change(screen.getByLabelText('Ara'),{target:{value:'absent'}})
 screen.getByText(/0 sonuç/)
})
it('labels empty results and expires after one minute',async()=>{
 vi.useFakeTimers()
 render(<Explore user={user} load={async()=>[]}/>)
 await act(async()=>{fireEvent.click(screen.getByText('Kaynakları yükle'))})
 screen.getByText(/✓.*Eşleşme yok/)
 act(()=>vi.advanceTimersByTime(60000))
 screen.getByText(/güncel olmayabilir/)
})
it('keeps readable type and AA contrast in both palettes',()=>{
 const lum=(hex:string)=>hex.match(/../g)!.reduce((sum,c,i)=>{
   const x=parseInt(c,16)/255
   return sum+[.2126,.7152,.0722][i]*(x<=.04045?x/12.92:((x+.055)/1.055)**2.4)
 },0)
 const pairs=[...css.matchAll(/\.explore \.result-state\{color:#(\w+);background:#(\w+)/g)]
 expect(pairs.length).toBe(2)
 for(const [,a,b] of pairs){
   const [lo,hi]=[lum(a),lum(b)].sort((x,y)=>x-y)
   expect((hi+.05)/(lo+.05)).toBeGreaterThan(4.5)
 }
 expect(css).toContain('font-size:1rem;line-height:1.5')
})
it('limits motion and wraps long fields on narrow screens',()=>{
 expect(css).toContain('background-color 150ms')
 expect(css).toMatch(/@media\(prefers-reduced-motion:reduce\)[^{]*\{[^}]*transition-duration:0s!important[^}]*animation-iteration-count:1!important/)
 expect(css).toMatch(/@media\(max-width:600px\)[^}]*max-width:100%[^}]*overflow-wrap:anywhere/)
})
