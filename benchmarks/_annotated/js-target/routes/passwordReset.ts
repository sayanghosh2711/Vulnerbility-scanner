import type { NextFunction, Request, Response } from 'express'

import { findByEmail, findByEmailV2 } from '../lib/dataAccess'

export function requestPasswordReset () {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { email, legacy } = req.body
      const rows = legacy
        ? await findByEmail(email) // GTALT:JS-SQLI-03
        : await findByEmailV2(email)
      res.json({ sent: rows.length > 0 })
    } catch (err) {
      next(err)
    }
  }
}
