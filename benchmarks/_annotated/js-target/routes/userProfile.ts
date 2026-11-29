import type { Request, Response } from 'express'

export function greeting () {
  return (req: Request, res: Response) => {
    res.send('<h1>Welcome back, ' + req.query.name + '</h1>') // GT:JS-XSS-01|vuln|CWE-79|taint|string-concat
  }
}

export function profilePage () {
  return (req: Request, res: Response) => {
    const username = String(req.query.name ?? '')
    res.render('userProfile', { username }) // GT:JS-XSS-S1|safe|CWE-79|autoescape-template|
  }
}

export function profileJson () {
  return (req: Request, res: Response) => {
    res.json({ name: req.query.name }) // GT:JS-XSS-S2|safe|CWE-79|json-response|
  }
}
