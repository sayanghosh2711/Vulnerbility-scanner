import type { NextFunction, Request, Response } from 'express'

import * as security from '../lib/insecurity'
import { sequelize, User } from '../models'

export function login () {
  return (req: Request, res: Response, next: NextFunction) => {
    const email = req.body.email || ''
    const pass = security.hash(req.body.password || '')
    sequelize.query(`SELECT * FROM Users WHERE email = '${email}' AND password = '${pass}' AND deletedAt IS NULL`, { model: User, plain: true }) // GT:JS-SQLI-01|vuln|CWE-89|taint|template-literal,promise-chain
      .then((user: any) => {
        if (!user) {
          res.status(401).send('Invalid email or password.')
          return
        }
        res.json({ token: security.authorize({ id: user.id, email: user.email, role: user.role }) })
      })
      .catch(next)
  }
}
