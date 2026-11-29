import type { Request, Response } from 'express'

import { reviews } from '../lib/mongo'

export function showReviews () {
  return async (req: Request, res: Response) => {
    const id = req.params.id
    const found = await reviews.find({ $where: 'this.product == ' + id }).toArray()
    res.json(found)
  }
}

export function likeReview () {
  return async (req: Request, res: Response) => {
    const result = await reviews.updateMany({ _id: req.body.id }, { $inc: { likesCount: 1 } })
    res.json(result)
  }
}

export function showReviewsV2 () {
  return async (req: Request, res: Response) => {
    const found = await reviews.find({ product: Number(req.params.id) }).toArray()
    res.json(found)
  }
}
