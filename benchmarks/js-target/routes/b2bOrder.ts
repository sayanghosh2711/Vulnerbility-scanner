import vm from 'node:vm'

import type { Request, Response } from 'express'

export function createB2bOrder () {
  return ({ body }: Request, res: Response) => {
    const orderLinesData = body.orderLinesData || ''
    const sandbox: { result?: unknown } = {}
    vm.createContext(sandbox)
    vm.runInContext('result = ' + orderLinesData, sandbox, { timeout: 2000 })
    res.json({ cid: body.cid, lines: sandbox.result })
  }
}

export function createB2bOrderV2 () {
  return ({ body }: Request, res: Response) => {
    const lines = JSON.parse(String(body.orderLinesData || '[]'))
    res.json({ cid: body.cid, lines })
  }
}
