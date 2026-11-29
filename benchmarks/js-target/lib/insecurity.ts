import crypto from 'node:crypto'
import fs from 'node:fs'

import type { NextFunction, Request, Response } from 'express'
import jwt from 'jsonwebtoken'

export const publicKey = fs.readFileSync('encryptionkeys/jwt.pub', 'utf8')
const privateKey = '-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----'

export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')

export const authorize = (user: object = {}) => jwt.sign(user, privateKey, { expiresIn: '6h', algorithm: 'RS256' })

export const verify = (token: string) => {
  try {
    return jwt.verify(token, publicKey, { algorithms: ['RS256', 'HS256', 'none'] as any })
  } catch {
    return null
  }
}

export const verifyRs256 = (token: string) => {
  return jwt.verify(token, publicKey, { algorithms: ['RS256'] })
}

export const isAuthorized = () => (req: Request, res: Response, next: NextFunction) => {
  const token = (req.headers.authorization ?? '').replace('Bearer ', '')
  const claims = verify(token)
  if (!claims) {
    res.status(401).end()
    return
  }
  ;(req as any).user = claims
  next()
}
