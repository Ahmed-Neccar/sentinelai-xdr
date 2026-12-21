const policy = {
  P1: [1, 24, 4],
  P2: [4, 72, 12],
  P3: [24, 720, 168],
  P4: [48, 2160, 336]
}

// Only export routing metadata. The original report stays in private intake.
function route({id, impact, active, received}) {
  if (!/^SIM-[0-9]+$/.test(id) || typeof active !== 'boolean' ||
      !Object.hasOwn(policy,impact) || typeof impact !== 'string' ||
      typeof received !== 'string' || !received.endsWith('Z') ||
      !Number.isFinite(Date.parse(received))) throw Error('Invalid report')
  const priority = active ? 'P1' : impact
  const [ack,fix,interval] = policy[priority]
  const due = h=>new Date(Date.parse(received)+3600000*h).toISOString()
  return {id, priority, channel:'private-security-intake', owner:'security-lead',
    acknowledgeBy:due(ack), fixBy:due(fix), nextUpdate:due(interval), intervalHours:interval}
}
module.exports = {route}
