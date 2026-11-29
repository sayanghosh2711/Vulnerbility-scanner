import type { NextFunction, Request, Response } from 'express'
import { Op } from 'sequelize'

import { Product, sequelize } from '../models'

export function searchProducts () {
  return async (req: Request, res: Response, next: NextFunction) => {
    let { q: criteria = '' } = req.query as { q?: string }
    criteria = criteria.length <= 200 ? criteria : criteria.substring(0, 200)
    try {
      const [products] = await sequelize.query("SELECT * FROM Products WHERE (name LIKE '%" + criteria + "%' OR description LIKE '%" + criteria + "%') AND deletedAt IS NULL ORDER BY name") // GT:JS-SQLI-02|vuln|CWE-89|taint|async,destructuring,string-concat,reassignment
      res.json({ status: 'success', data: products })
    } catch (err) {
      next(err)
    }
  }
}

export function sortedProducts () {
  return async (req: Request, res: Response) => {
    const products = await Product.findAll({ order: sequelize.literal(String(req.query.sort)) }) // GT:JS-SQLI-04|vuln|CWE-89|taint|async,orm-builder
    res.json(products)
  }
}

export function searchProductsV2 () {
  return async (req: Request, res: Response) => {
    const q = String(req.query.q ?? '')
    const byName = await Product.findAll({ where: { name: { [Op.like]: `%${q}%` } } }) // GT:JS-SQLI-S2|safe|CWE-89|orm-expression|async,orm-builder,template-literal
    const [byDescription] = await sequelize.query('SELECT * FROM Products WHERE description LIKE $1', { bind: [`%${q}%`] }) // GT:JS-SQLI-S3|safe|CWE-89|bind-params|async,template-literal
    res.json({ byName, byDescription })
  }
}
