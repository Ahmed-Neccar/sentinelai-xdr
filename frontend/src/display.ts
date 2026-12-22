import {useState} from 'react'
import type {Language, Theme} from './i18n'

type Options = {language:Language; theme:Theme; basic:boolean}
function read(key:string):Options {
  try {
    const value = JSON.parse(localStorage.getItem(key) || '{}')
    const theme = value?.theme ?? localStorage.getItem('sentinel-theme')
    return {
      language:(value?.language ?? localStorage.getItem('sentinel-language'))==='tr'?'tr':'en',
      theme:theme==='light'||theme==='contrast'?theme:'dark',
      basic:value?.basic!==false
    }
  } catch { return {language:'en',theme:'dark',basic:true} }
}

export function useDisplay(user:{organization_id:string;id:string}|null) {
  const key='sentinel.display.v1.'+JSON.stringify(user?[user.organization_id,user.id]:null)
  const [state,setState]=useState(()=>({key,value:read(key)}))
  const value=state.key===key?state.value:read(key)
  if(state.key!==key)setState({key,value})
  function change(patch:Partial<Options>){
    const updated={...value,...patch}
    setState({key,value:updated})
    try {localStorage.setItem(key,JSON.stringify(updated))} catch { /* Session only */ }
  }
  return {...value,change}
}
