type Observation = { severity: string, host_id?: string | null }

// Validate and count the same references. A citation identifies a visible row, not a claim.
function citedRows(rows: Observation[], answer: string, devices: boolean) {
  if (!/\[\d/.test(answer) || /[\[\]]/.test(answer.replace(/\[[\d, ]+\]/g, ''))) throw Error()
  const cited = new Set<number>()
  for (const match of answer.matchAll(/\[([\d, ]+)\]/g)) {
    for (const ref of match[1].split(',')) {
      const index = Number(ref) - 1
      if (!/^[1-9]\d*$/.test(ref.trim()) || index >= rows.length ||
          (devices && !rows[index].host_id)) throw Error()
      cited.add(index)
    }
  }
  return cited
}

export function evidenceBrief(rows: Observation[], answer?: string, devices = false) {
  if (!rows.length) return undefined
  const cited = answer === undefined ? undefined : citedRows(rows, answer, devices)
  const hosts = new Set<string>()
  let missing = 0, critical = 0, high = 0, uncitedPriority = 0
  let firstCritical = -1, firstHigh = -1
  rows.forEach((row, i) => {
    if (row.host_id) hosts.add(row.host_id)
    else missing++
    if (row.severity === 'critical') {
      critical++
      if (firstCritical < 0) firstCritical = i
    } else if (row.severity === 'high') {
      high++
      if (firstHigh < 0) firstHigh = i
    } else return
    if (cited && !cited.has(i)) uncitedPriority++
  })
  return {
    critical, high, hosts: hosts.size, missing, cited: cited?.size, uncitedPriority,
    priority: firstCritical < 0 ? firstHigh : firstCritical
  }
}
