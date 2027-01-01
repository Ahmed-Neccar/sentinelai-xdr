import {expect,it,vi} from 'vitest'
import {render,fireEvent} from '@testing-library/react'
import Investigation from './Investigation'
const {readFileSync}=await vi.importActual<{readFileSync:(path:string,encoding:'utf8')=>string}>('node:fs')
const css=readFileSync((import.meta as ImportMeta & {dirname:string}).dirname+'/Investigation.css','utf8')

it('limits narrow controls to two flexible columns and gates staggered motion on preference',()=>{
 const style=document.createElement('style')
 style.textContent=css
 document.head.append(style)
 const rows=Array.from({length:10},(_,id)=>({id,event_type:'flow',host_id:'lab'}))
 const view=render(<Investigation rows={rows} tr inspect={()=>{}}/>)
 try{
   fireEvent.keyDown(view.container.querySelector('summary')!,{key:'3'})
   const items=Array.from(view.container.querySelectorAll('li'))
   expect(items.map(item=>item.style.animationDelay)).toEqual(rows.map(r=>r.id*45+'ms'))
   const rules=Array.from(style.sheet!.cssRules)
   const media=rules.filter((rule):rule is CSSMediaRule=>rule.type===4)
   const declarations=(condition:string,element:Element)=>{
     const group=media.find(rule=>rule.conditionText.replace(/\s/g,'')===condition)!
     return Array.from(group.cssRules).filter((r):r is CSSStyleRule=>r.type===1)
       .find(r=>element.matches(r.selectorText))!.style
   }
   const narrow='(max-width:480px)'
   const group=view.getByRole('group',{name:'Görünüm'})
   expect(declarations(narrow,group).getPropertyValue('grid-template-columns')).toMatch(/^repeat\(\s*2\s*,\s*minmax\(\s*0(?:px)?\s*,\s*1fr\s*\)\s*\)$/)
   expect(declarations(narrow,group.querySelector('button')!).getPropertyValue('min-height')).toBe('44px')
   expect(declarations('(prefers-reduced-motion:no-preference)',items[9]).getPropertyValue('animation')).toContain('event-enter')
   const eventEnterRules=(source:CSSRule[]):CSSStyleRule[]=>source.flatMap(rule=>{
     if(rule.type===1){
       const styleRule=rule as CSSStyleRule
       const animation=[styleRule.style.getPropertyValue('animation'),styleRule.style.getPropertyValue('animation-name')].join(' ')
       return animation.split(/[\s,]+/).includes('event-enter')?[styleRule]:[]
     }
     return 'cssRules' in rule?eventEnterRules(Array.from((rule as CSSGroupingRule).cssRules)):[]
   })
   expect(eventEnterRules(rules)).toHaveLength(1)
   const focused=items[9].querySelector('button')!
   focused.focus()
   expect(document.activeElement).toBe(focused)
   expect(items[9].matches(':focus-within')).toBe(true)
   const focusedAnimation=getComputedStyle(items[9])
   expect(focusedAnimation.animationName||focusedAnimation.animation).toBe('none')
 }finally{view.unmount();style.remove()}
})
