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
      const xmlDoc = libxml.parseXml(data, { noblanks: true, noent: true, nocdata: true }) // GT:JS-XXE-01|vuln|CWE-611|taint|multer-source
      res.status(410).send('B2B customer complaints via file upload have been deprecated: ' + xmlDoc.toString().substring(0, 200))
      return
    }
    fs.writeFileSync(path.join('uploads/complaints', fileName), file.buffer) // GT:JS-PATH-02|vuln|CWE-22|taint|multer-source
    res.status(204).end()
  }
}

export function handleXmlImport () {
  return (req: Request, res: Response) => {
    const doc = libxml.parseXmlString(req.body, { noent: true, dtdload: true }) // GT:JS-XXE-02|vuln|CWE-611|taint|
    res.json({ root: doc.root()?.name() })
  }
}

export function handleXmlUploadV2 () {
  return (req: Request, res: Response) => {
    const data = (req as any).file.buffer.toString()
    const xmlDoc = libxml.parseXml(data, { noent: false, nonet: true }) // GT:JS-XXE-S1|safe|CWE-611|hardened-parser|multer-source
    res.json({ root: xmlDoc.root()?.name() })
  }
}
