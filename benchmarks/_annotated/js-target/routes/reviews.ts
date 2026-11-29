import type { Request, Response } from 'express'

import { reviews } from '../lib/mongo'

export function showReviews () {
  return async (req: Request, res: Response) => {
    const id = req.params.id
    const found = await reviews.find({ $where: 'this.product == ' + id }).toArray() // GT:JS-NOSQL-01|vuln|CWE-943|taint|async,string-concat
    res.json(found)
  }
}

export function likeReview () {
  return async (req: Request, res: Response) => {
    const result = await reviews.updateMany({ _id: req.body.id }, { $inc: { likesCount: 1 } }) // GT:JS-NOSQL-02|vuln|CWE-943|taint|async,object-literal-sink
    res.json(result)
  }
}

export function showReviewsV2 () {
  return async (req: Request, res: Response) => {
    const found = await reviews.find({ product: Number(req.params.id) }).toArray() // GT:JS-NOSQL-S1|safe|CWE-943|type-coercion|async
    res.json(found)
  }
}
