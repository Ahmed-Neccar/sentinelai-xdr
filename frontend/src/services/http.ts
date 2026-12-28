/**
 * The one place that talks to the server.
 *
 * Components never call `fetch` themselves: they use `api()` (or a typed adapter in this folder
 * that wraps it). That keeps the access token, the silent renewal after a 401, the "session has
 * ended" signal and the error text in one module, so a security change on the server is one
 * change here and not a hunt through the screens.
 */

export const API = '/api/v1'
export const SENSOR_CONTROL = 'http://127.0.0.1:8765'

let accessToken = ''
let sessionGeneration = 0
let renewalFlight: { generation: number; promise: Promise<string | null> } | null = null
let language: 'en' | 'tr' = 'en'
// Called when the server will no longer renew the session (it ended, was revoked or hit its time limit).
let sessionLost: () => void = () => {}

export const getAccessToken = () => accessToken
export const setAccessToken = (token: string) => {
  // Login, sign-out and account replacement invalidate requests from the previous identity.
  accessToken = token
  sessionGeneration++
  renewalFlight = null
}
export const setHttpLanguage = (value: 'en' | 'tr') => { language = value }
export const setSessionLostHandler = (handler: () => void) => { sessionLost = handler }

/** Talks to the local Windows sensor controller (a program on this computer, not the server). */
export async function sensorControl<T>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch(`${SENSOR_CONTROL}${path}`, {
    ...init,
    headers: { 'Content-Type': 'application/json', ...init.headers },
    cache: 'no-store',
  })
  const body = await res.json().catch(() => ({}))
  if (!res.ok) throw Error(language==='tr'?'Windows sensör denetleyicisi isteği tamamlayamadı.':body?.error || 'The Windows sensor controller could not complete this request.')
  return body as T
}

export function failureMessage(status: number, body: any): string {
  const fields = body?.error?.details?.fields as { location: string; message: string }[] | undefined
  if (language === 'tr' && status !== 502) {
    const messages: Record<number,string> = {
      400:'Geçersiz istek',401:'Oturum açmanız gerekiyor',403:'Erişim reddedildi',
      404:'Kayıt bulunamadı',409:'Kayıt çakışması',422:'Girilen bilgileri kontrol edin',
      429:'Çok fazla istek gönderildi. Daha sonra tekrar deneyin.'
    }
    const names = Array.isArray(fields) ? fields.map(f => f?.location).filter(Boolean).join(', ') : ''
    return [messages[status] ?? `İstek başarısız (${status})`, names].filter(Boolean).join(' — ')
  }
  const detail = fields?.map(f => `${f.location}: ${f.message}`).join('; ')
  const statusMessage = status === 502
    ? (language === 'tr'
      ? 'Giriş servisine ulaşılamıyor (502). Uygulama sunucusunu başlatıp yeniden deneyin.'
      : 'The sign-in service is unavailable (502). Start the application server and try again.')
    : null
  if(language==='tr' && statusMessage) return statusMessage
  return [body?.error?.message || statusMessage || (language==="tr" ? `İstek başarısız (${status})` : `Request failed (${status})`), detail].filter(Boolean).join(' — ')
}

function verifyGeneration(generation: number) {
  if (generation !== sessionGeneration) {
    throw Error(language === 'tr' ? 'Oturum değişti; önceki isteğin sonucu kullanılmadı.' : 'Session changed; the previous request result was discarded.')
  }
}

function endCurrentSession(generation: number) {
  verifyGeneration(generation)
  sessionLost()
  // Also clear in standalone consumers if no session-lost callback changes the token.
  if (generation === sessionGeneration) setAccessToken('')
}

function renewSession(generation: number, originalToken: string): Promise<string | null> {
  verifyGeneration(generation)
  if (!accessToken || !originalToken) return Promise.resolve(null)
  if (accessToken !== originalToken) return Promise.resolve(accessToken)
  if (renewalFlight?.generation === generation) return renewalFlight.promise
  const controller = new AbortController()
  const deadline = setTimeout(() => controller.abort(new DOMException('Session renewal timed out', 'TimeoutError')), 12_000)
  const promise = (async () => {
    try {
      const renewal = await fetch(API + '/auth/refresh', { method: 'POST', credentials: 'include', signal: controller.signal })
      verifyGeneration(generation)
      controller.signal.throwIfAborted()
      if (!renewal.ok) { endCurrentSession(generation); return null }
      const body: unknown = await renewal.json().catch(error => {
        if (controller.signal.aborted) throw error
        return null
      })
      verifyGeneration(generation)
      controller.signal.throwIfAborted()
      const token = body && typeof body === 'object' && 'access_token' in body ? body.access_token : null
      if (typeof token !== 'string' || !token.trim()) { endCurrentSession(generation); return null }
      // Renewal changes the token but not the authenticated identity generation.
      accessToken = token
      return token
    } finally {
      clearTimeout(deadline)
    }
  })()
  const flight = { generation, promise }
  renewalFlight = flight
  const clear = () => { if (renewalFlight === flight) renewalFlight = null }
  void promise.then(clear, clear)
  return promise
}

// A caller may leave its route without cancelling another request's shared renewal.
function awaitRenewal(promise: Promise<string | null>, signal?: AbortSignal | null): Promise<string | null> {
  if (!signal) return promise
  return new Promise((resolve, reject) => {
    const abort = () => reject(signal.reason)
    if (signal.aborted) { abort(); return }
    signal.addEventListener('abort', abort, { once: true })
    const cleanup = () => signal.removeEventListener('abort', abort)
    void promise.then(value => { cleanup(); resolve(value) }, error => { cleanup(); reject(error) })
  })
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const generation = sessionGeneration
  const originalToken = accessToken
  const headers = new Headers(init.headers)
  if (originalToken) headers.set('Authorization', `Bearer ${originalToken}`)
  if (init.body && !(init.body instanceof FormData)) headers.set('Content-Type', 'application/json')
  let res = await fetch(API + path, { ...init, headers, credentials: 'include' })
  verifyGeneration(generation)
  if (res.status === 401 && originalToken && !['/auth/login', '/auth/refresh', '/auth/logout'].includes(path)) {
    init.signal?.throwIfAborted()
    const token = await awaitRenewal(renewSession(generation, originalToken), init.signal)
    verifyGeneration(generation)
    init.signal?.throwIfAborted()
    if (token) {
      headers.set('Authorization', `Bearer ${token}`)
      res = await fetch(API + path, { ...init, headers, credentials: 'include' })
      verifyGeneration(generation)
    }
  }
  if (!res.ok) {
    const body = await res.json().catch(() => ({}))
    verifyGeneration(generation)
    throw Error(failureMessage(res.status, body))
  }
  if (res.status === 204) return undefined as T
  const body = await res.json() as T
  verifyGeneration(generation)
  return body
}

/** Invalidate the client immediately, then attempt server revocation once without renewal. */
export async function endSession(): Promise<boolean> {
  const token = accessToken
  setAccessToken('')
  const headers = new Headers()
  if (token) headers.set('Authorization', `Bearer ${token}`)
  try {
    const response = await fetch(API + '/auth/logout', {
      method: 'POST', headers, credentials: 'include', signal: AbortSignal.timeout(5000)
    })
    return response.ok
  } catch {
    return false
  }
}

/** Download a file the server builds (for example a CSV report) with the current session. */
export async function download(path: string): Promise<Blob> {
  const generation = sessionGeneration
  const res = await fetch(API + path, { headers: { Authorization: `Bearer ${accessToken}` }, credentials: 'include' })
  verifyGeneration(generation)
  if (!res.ok) throw Error(language==='tr'?'İndirme başarısız':'Download failed')
  const blob = await res.blob()
  verifyGeneration(generation)
  return blob
}
