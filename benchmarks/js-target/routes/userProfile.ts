import type { Request, Response } from 'express'

export function greeting () {
  return (req: Request, res: Response) => {
    res.send('<h1>Welcome back, ' + req.query.name + '</h1>')
  }
}

export function profilePage () {
  return (req: Request, res: Response) => {
    const username = String(req.query.name ?? '')
    res.render('userProfile', { username })
  }
}

export function profileJson () {
  return (req: Request, res: Response) => {
    res.json({ name: req.query.name })
  }
}
