import { QueryTypes } from 'sequelize'

import { sequelize } from '../models'

export async function findByEmail (email: string) {
  return await sequelize.query("SELECT id, email FROM Users WHERE email = '" + email + "'", { type: QueryTypes.SELECT })
}

export async function findByEmailV2 (email: string) {
  return await sequelize.query('SELECT id, email FROM Users WHERE email = :email', { replacements: { email }, type: QueryTypes.SELECT })
}
