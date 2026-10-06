export function Card({ title, sub, actions, children, className = '', pad = true }) {
  return (
    <section className={`card ${pad ? 'card--pad' : ''} ${className}`}>
      {title ? (
        <header className="card__head">
          <div style={{ minWidth: 0 }}>
            <div className="card__title">{title}</div>
            {sub ? <div style={{ fontSize: 12, color: 'var(--text-dim)' }} className="mono">{sub}</div> : null}
          </div>
          {actions ? <div>{actions}</div> : null}
        </header>
      ) : null}
      {pad === false ? <div className="card__body" style={{ padding: 0 }}>{children}</div> : <div className="card__body">{children}</div>}
    </section>
  )
}

export default Card