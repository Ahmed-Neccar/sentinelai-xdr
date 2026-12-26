import {afterEach,it,expect,vi} from 'vitest'
import {cleanup,render,screen,fireEvent} from '@testing-library/react'
import {Board,Commands} from './Operations'
afterEach(()=>{cleanup();vi.restoreAllMocks()})
const inspect=vi.fn()
const props={actor:'a',roles:['analyst'],tr:false,inspect}
it('bounds 10000 events and keeps directed asset counts and evidence',()=>{
 const rows=Array.from({length:10000},(_,i)=>({src_ip:'a',dst_ip:'b'+i%20,id:i}))
 render(<Board {...props} events rows={rows}/>)
 fireEvent.click(screen.getByText(/Network topology/))
 expect(screen.getAllByText(/Sample event/)).toHaveLength(12)
 fireEvent.click(screen.getByText('→',{selector:'button'}))
 fireEvent.click(screen.getByText('b19'))
 expect(screen.getByText(/Received 500/)).toBeTruthy()
 fireEvent.click(screen.getByText(/Sample event/))
 expect(inspect).toHaveBeenCalledWith(rows[19])
})
it('filters commands, moves focus and restores on escape and selection',()=>{
 const run=vi.fn()
 render(<><button>origin</button><Commands tr={false} choices={[{name:'Cases',run},{name:'Hosts',run}]}/></>)
 const dialog=document.querySelector('dialog')!
 dialog.showModal=()=>dialog.open=true
 dialog.close=()=>dialog.open=false
 const origin=screen.getByText('origin')
 origin.focus()
 fireEvent.keyDown(window,{ctrlKey:true,key:'k'})
 const input=screen.getByRole('textbox')
 expect(document.activeElement).toBe(input)
 fireEvent.keyDown(input,{key:'ArrowDown'})
 expect(document.activeElement).toBe(screen.getByText('Cases'))
 fireEvent.keyDown(dialog,{key:'Escape'})
 expect(document.activeElement).toBe(origin)
 fireEvent.keyDown(window,{metaKey:true,key:'k'})
 fireEvent.change(input,{target:{value:'host'}})
 expect(screen.queryByText('Cases')).toBeNull()
 fireEvent.keyDown(input,{key:'Enter'})
 expect(run).toHaveBeenCalledOnce()
 expect(document.activeElement).toBe(origin)
})
it('summarizes active cases and limits priority queue to workers',()=>{
 const rows=[{id:1,status:'new',priority:'p3',assigned_to:'a',title:'mine'},{id:2,status:'investigating',priority:'p1',title:'urgent'},{id:3,status:'resolved',title:'closed'}]
 const board=(role:string)=><Board {...props} roles={[role]} events={false} rows={rows}/>
 const view=render(board('analyst'))
 fireEvent.click(screen.getByText(/Analyst queue/))
 expect(screen.getAllByRole('button')[0].textContent).toContain('urgent')
 fireEvent.click(screen.getByRole('checkbox'))
 fireEvent.click(screen.getByText(/p3/))
 expect(inspect).toHaveBeenCalledWith(rows[0])
 expect(screen.queryByText(/urgent/)).toBeNull()
 view.rerender(board('auditor'))
 expect(screen.queryByText(/Analyst queue/)).toBeNull()
 expect(screen.getByText(/Open 2/)).toBeTruthy()
})

it.each(['administrator','analyst'])('pages all assigned and unassigned cases for %s',role=>{
 const rows=Array.from({length:22},(_,id)=>({id,title:'Case '+id,status:'new',priority:'p1',assigned_to:id===1?'a':null}))
 render(<Board {...props} roles={[role]} events={false} rows={rows}/>)
 fireEvent.click(screen.getByText(/Analyst queue/))
 fireEvent.click(screen.getByText('Next'))
 fireEvent.click(screen.getByText('Next'))
 screen.getByText('21–22 / 22')
 fireEvent.click(screen.getByText('p1 · Case 21'))
 expect(inspect).toHaveBeenLastCalledWith(rows[21])
 fireEvent.click(screen.getByRole('checkbox'))
 screen.getByText('1–1 / 1')
 expect(screen.queryByText('Next')).toBeNull()
})
