import vm from 'node:vm'

import type { Request, Response } from 'express'

export function createB2bOrder () {
  return ({ body }: Request, res: Response) => {
    const orderLinesData = body.orderLinesData || ''
    const sandbox: { result?: unknown } = {}
    vm.createContext(sandbox)
    vm.runInContext('result = ' + orderLinesData, sandbox, { timeout: 2000 }) // GT:JS-CODE-02|vuln|CWE-94|taint|param-destructuring,string-concat
    res.json({ cid: body.cid, lines: sandbox.result })
  }
}

export function createB2bOrderV2 () {
  return ({ body }: Request, res: Response) => {
    const lines = JSON.parse(String(body.orderLinesData || '[]')) // GT:JS-CODE-S1|safe|CWE-94|json-parse|param-destructuring
    res.json({ cid: body.cid, lines })
  }
}
