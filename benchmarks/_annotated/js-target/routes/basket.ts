import type { Request, Response } from 'express'

import { Basket } from '../models'

export function retrieveBasket () {
  return async (req: Request, res: Response) => {
    const basket = await Basket.findOne({ where: { id: req.params.id } }) // GT:JS-AC-01|vuln|CWE-639|logic|async
    res.json({ status: 'success', data: basket })
  }
}

export function retrieveBasketV2 () {
  return async (req: Request, res: Response) => {
    const basket = await Basket.findOne({ where: { id: req.params.id, UserId: (req as any).user.id } }) // GT:JS-AC-S1|safe|CWE-639|owner-check|async
    res.json({ status: 'success', data: basket })
  }
}
