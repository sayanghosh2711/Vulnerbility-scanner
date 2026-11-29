import fs from 'node:fs'
import path from 'node:path'

import type { Request, Response } from 'express'
import libxml from 'libxmljs2'

export function handleComplaintUpload () {
  return (req: Request, res: Response) => {
    const file = (req as any).file
    const fileName: string = file.originalname
    if (fileName.toLowerCase().endsWith('.xml')) {
      const data = file.buffer.toString()
      const xmlDoc = libxml.parseXml(data, { noblanks: true, noent: true, nocdata: true })
      res.status(410).send('B2B customer complaints via file upload have been deprecated: ' + xmlDoc.toString().substring(0, 200))
      return
    }
    fs.writeFileSync(path.join('uploads/complaints', fileName), file.buffer)
    res.status(204).end()
  }
}

export function handleXmlImport () {
  return (req: Request, res: Response) => {
    const doc = libxml.parseXmlString(req.body, { noent: true, dtdload: true })
    res.json({ root: doc.root()?.name() })
  }
}

export function handleXmlUploadV2 () {
  return (req: Request, res: Response) => {
    const data = (req as any).file.buffer.toString()
    const xmlDoc = libxml.parseXml(data, { noent: false, nonet: true })
    res.json({ root: xmlDoc.root()?.name() })
  }
}
