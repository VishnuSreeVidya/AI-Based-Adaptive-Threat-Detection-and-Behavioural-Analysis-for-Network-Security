import { cn } from '../../utils/format'

const TONES = ['low', 'medium', 'high', 'info', 'neutral']

/**
 * Badge that communicates tone both visually (dot + colour) and in text,
 * so risk is never conveyed by colour alone.
 */
export function Badge({ tone = 'neutral', children, dot = true, className = '' }) {
  const safe = TONES.includes(tone) ? tone : 'neutral'
  const dotClass = safe === 'low' || safe === 'medium' || safe === 'high' ? `dot-${safe}` : 'dot-stopped'
  return (
    <span className={cn('badge', `badge--${safe}`, className)}>
      {dot ? <span className={`dot ${dotClass}`} aria-hidden="true" /> : null}
      <span>{children}</span>
    </span>
  )
}

export default Badge