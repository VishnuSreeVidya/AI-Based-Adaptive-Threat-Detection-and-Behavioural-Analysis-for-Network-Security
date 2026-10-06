import React from 'react'

export function PageHead({ title, desc, actions }) {
  return (
    <div className="page-head">
      <div>
        <h1 className="page-head__title">{title}</h1>
        {desc ? <p className="page-head__desc">{desc}</p> : null}
      </div>
      {actions ? <div className="page-head__actions">{actions}</div> : null}
    </div>
  )
}

export default PageHead