import path from 'node:path'

import type { Request, Response } from 'express'

export function serveFile () {
  return ({ params }: Request, res: Response) => {
    const file = params.file
    if (file.endsWith('.md') || file.endsWith('.pdf')) {
      res.sendFile(path.resolve('ftp/', file)) // GT:JS-PATH-01|vuln|CWE-22|taint|param-destructuring,weak-validation
    } else {
      res.status(403).send('Only .md and .pdf files are allowed!')
    }
  }
}

export function serveFileV2 () {
  return ({ params }: Request, res: Response) => {
    res.sendFile(path.basename(params.file), { root: path.resolve('ftp') }) // GT:JS-PATH-S1|safe|CWE-22|basename-plus-root|param-destructuring
  }
}
