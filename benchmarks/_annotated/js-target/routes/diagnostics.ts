import { exec, execFile } from 'node:child_process'
import net from 'node:net'
import { promisify } from 'node:util'

import type { NextFunction, Request, Response } from 'express'

const execAsync = promisify(exec)

export function pingHost () {
  return (req: Request, res: Response) => {
    exec('ping -c 1 ' + req.query.host, (_err, stdout) => { // GT:JS-CMDI-01|vuln|CWE-78|taint|string-concat,callback
      res.send(stdout)
    })
  }
}

export function convertImage () {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { file, format } = req.body
      const { stdout } = await execAsync(`convert ${file} out.${format}`) // GT:JS-CMDI-02|vuln|CWE-78|taint|async,destructuring,template-literal,aliased-sink
      res.send(stdout)
    } catch (err) {
      next(err)
    }
  }
}

export function pingHostV2 () {
  return (req: Request, res: Response) => {
    const host = String(req.query.host ?? '')
    if (net.isIP(host) === 0) {
      res.status(400).end()
      return
    }
    execFile('ping', ['-c', '1', host], (_err, stdout) => { // GT:JS-CMDI-S1|safe|CWE-78|argv-list-validated|callback
      res.send(stdout)
    })
  }
}
