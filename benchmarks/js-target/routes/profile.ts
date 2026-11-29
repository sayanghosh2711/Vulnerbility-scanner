import fs from 'node:fs'

import axios from 'axios'
import type { NextFunction, Request, Response } from 'express'

import { User } from '../models'

const ALLOWED_IMAGE_HOSTS = new Set(['images.example.com', 'cdn.example.com'])

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const url = req.body.imageUrl
      const response = await fetch(url)
      const image = Buffer.from(await response.arrayBuffer())
      fs.writeFileSync(`uploads/profile/${(req as any).user.id}.jpg`, image)
      res.status(204).end()
    } catch (err) {
      next(err)
    }
  }
}

export function profileImageUrlUploadV2 () {
  return async (req: Request, res: Response) => {
    const target = new URL(String(req.body.imageUrl))
    if (target.protocol !== 'https:' || !ALLOWED_IMAGE_HOSTS.has(target.hostname)) {
      res.status(400).end()
      return
    }
    const response = await fetch(target, { redirect: 'error' })
    res.status(response.ok ? 204 : 502).end()
  }
}

export function notifyWebhook () {
  return async (req: Request, res: Response) => {
    const { target: { host, port }, payload } = req.body
    const result = await axios.post(`http://${host}:${port}/hook`, payload)
    res.json({ status: result.status })
  }
}

export function updateUsername () {
  return async (req: Request, res: Response) => {
    const { username } = req.body
    let rendered = username
    const match = /#\{(.*)\}/.exec(username)
    if (match) {
      rendered = eval(match[1])
    }
    await User.update({ username: rendered }, { where: { id: (req as any).user.id } })
    res.json({ username: rendered })
  }
}
