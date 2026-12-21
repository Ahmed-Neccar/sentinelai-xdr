import {localDate} from '../../format'
import type { Language } from '../../i18n'

type Stats = { accepted?: number; duplicates?: number; quarantined?: number }
type Job = { data_source_id: string; adapter: string; original_filename: string; created_at: string; stats?: Stats }
type Source = { id: string; name: string; source_type: string; config?: { connector_managed?: boolean } }

export function recentJobs(sources: Source[], jobs: Job[]) {
  const result = new Map<string, Job>()
  for (const source of sources) {
    if (!source.config?.connector_managed) continue
    const job = jobs.find(j => j.data_source_id === source.id && j.adapter === source.source_type &&
      j.original_filename === 'cloud-connector-' + source.source_type + '.json')
    if (job) result.set(source.name, job)
  }
  return result
}

export function Counts({ stats, language }: { stats?: Stats; language: Language }) {
  const tr = language === 'tr'
  return <div style={{display:'flex',gap:12,flexWrap:'wrap'}}>
    <span>{tr?'Kabul edilen':'Accepted'} <b>{stats?.accepted ?? '—'}</b></span>
    <span>{tr?'Yinelenen':'Duplicates'} <b>{stats?.duplicates ?? '—'}</b></span>
    <span>{tr?'Karantina':'Quarantined'} <b>{stats?.quarantined ?? '—'}</b></span>
  </div>
}

export function JobSummary({ job, language }: { job?: Job; language: Language }) {
  if (!job) return <small>{language==='tr'?'Son kayıtlarda eşleşme yok':'No matching recent job'}</small>
  return <>
    <time dateTime={job.created_at}>{localDate(job.created_at, language)}</time>
    <Counts stats={job.stats} language={language}/>
  </>
}
