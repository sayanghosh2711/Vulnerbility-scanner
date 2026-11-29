import type { Request, Response } from 'express'

import { Basket } from '../models'

export function retrieveBasket () {
  return async (req: Request, res: Response) => {
    const basket = await Basket.findOne({ where: { id: req.params.id } })
    res.json({ status: 'success', data: basket })
  }
}

export function retrieveBasketV2 () {
  return async (req: Request, res: Response) => {
    const basket = await Basket.findOne({ where: { id: req.params.id, UserId: (req as any).user.id } })
    res.json({ status: 'success', data: basket })
  }
}
