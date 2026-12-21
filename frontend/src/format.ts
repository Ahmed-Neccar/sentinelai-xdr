export function localDate(value:string | number, language:string, timeZone?:string):string{
  const instant=new Date(value)
  if(!Number.isFinite(instant.getTime())) return '—'
  try {
    return instant.toLocaleString(language.toLowerCase().startsWith('tr')?'tr-TR':'en-US',{dateStyle:'medium',timeStyle:'long',timeZone})
  } catch(error){
    if(!(error instanceof RangeError) || !timeZone || timeZone==='UTC') throw error
    return localDate(value,language,'UTC')
  }
}
