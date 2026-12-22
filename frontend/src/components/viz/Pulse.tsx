/** A heartbeat ring: expanding while a sensor reports, still and grey when it does not. */
export default function Pulse({ online, label }: { online: boolean; label: string }) {

  return (
    <span className={`pulse ${online ? 'on' : 'off'}`} role="img" aria-label={label}>
      {online && <span className="pulse-ring" />}
      <span className="pulse-dot" />
    </span>
  )
}
