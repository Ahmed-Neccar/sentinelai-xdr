import {expect,it} from 'vitest'
import {safeCell,sheet} from './AccountLab'

it.each(['＝1','＋2','－3','＠inert','\u2060=1','\u202e+2','\u200d-3','\u00a0＠inert'])('treats localized/format-prefixed formula-like text as literal %#',value=>{
  expect(safeCell(value)).toBe("'"+value)
  expect(sheet([[value]],false)).toContain('"'+"'"+value+'"')
})
it('preserves ordinary Unicode text and quote escaping without rewriting evidence',()=>{
  expect(safeCell('İstanbul — صبنجة')).toBe('İstanbul — صبنجة')
  expect(safeCell('abc＝1')).toBe('abc＝1')
  expect(sheet([['quoted "text", next']],false)).toContain('"quoted ""text"", next"')
})
it('handles a structured JSON field containing a non-callable toString member',()=>{
  expect(safeCell({toString:null,fixture:'data'})).toBe('{"toString":null,"fixture":"data"}')
})
