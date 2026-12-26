export function Card({ title, sub, actions, children, className = '', pad = true }) {
  return (
    <section className={`card ${pad ? 'card--pad' : ''} ${className}`}>
      {title ? (
        <header className="card__head">
          <div style={{ minWidth: 0 }}>
            <div className="card__title">{title}</div>
            {sub ? <div className="card__sub">{sub}</div> : null}
          </div>
          {actions ? <div className="card__head-actions">{actions}</div> : null}
        </header>
      ) : null}
      {pad === false ? <div className="card__body" style={{ padding: 0 }}>{children}</div> : <div className="card__body">{children}</div>}
    </section>
  )
}

export default Card