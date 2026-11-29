import type { Request, Response } from 'express'
import jwt from 'jsonwebtoken'

import { User } from '../models'

export function deleteUser () {
  return async (req: Request, res: Response) => {
    await User.destroy({ where: { id: req.params.id } })
    res.status(204).end()
  }
}

export function adminPanel () {
  return async (req: Request, res: Response) => {
    const token = (req.headers.authorization ?? '').replace('Bearer ', '')
    const claims: any = jwt.decode(token)
    if (claims?.role !== 'admin') {
      res.status(403).end()
      return
    }
    res.json(await User.findAll({ attributes: ['id', 'email', 'role'] }))
  }
}
