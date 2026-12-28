import { Component, type ReactNode } from 'react'

// Last-resort render/lifecycle recovery, not an API error handler. Never render
// exception text, payloads, tokens or a misleading successful workspace state.
export class RootRecovery extends Component<{children:ReactNode}, {failed:boolean}> {
  state = {failed:false}
  static getDerivedStateFromError() {
    return {failed:true}
  }
  render() {
    if (!this.state.failed) return this.props.children
    return <main id="runtime-recovery" style={{boxSizing:'border-box',minHeight:'100vh',display:'grid',placeItems:'center',padding:24,background:'#0a0e13',color:'#e9f3f4',fontFamily:'system-ui,sans-serif'}}>
      <section style={{boxSizing:'border-box',width:'100%',maxWidth:540,border:'1px solid #365454',borderRadius:16,padding:24,background:'#142022',lineHeight:1.55,overflowWrap:'anywhere'}}>
        <h1 id="runtime-recovery-title" tabIndex={-1} ref={node=>{node?.focus()}} style={{margin:0,fontSize:'1.5rem',color:'#e9f3f4'}}>SentinelAI XDR</h1>
        <div role="alert">
          <p lang="en">The workspace could not display. Current data and any in-progress action are not confirmed. Reload to try again.</p>
          <p lang="tr">Çalışma alanı görüntülenemedi. Güncel veriler ve devam eden işlemler doğrulanamadı. Yeniden yükleyip deneyin.</p>
        </div>
        <button type="button" onClick={()=>window.location.reload()} style={{display:'inline-flex',alignItems:'center',minHeight:44,padding:'0 18px',border:'1px solid #67ddd0',borderRadius:8,color:'#c1fff6',background:'#142022',fontWeight:600,textDecoration:'underline'}}>Reload / Yeniden yükle</button>
      </section>
    </main>
  }
}
