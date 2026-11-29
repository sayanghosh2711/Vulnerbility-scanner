import { QueryTypes } from 'sequelize'

import { sequelize } from '../models'

export async function findByEmail (email: string) {
  return await sequelize.query("SELECT id, email FROM Users WHERE email = '" + email + "'", { type: QueryTypes.SELECT }) // GT:JS-SQLI-03|vuln|CWE-89|taint|cross-file,async,string-concat
}

export async function findByEmailV2 (email: string) {
  return await sequelize.query('SELECT id, email FROM Users WHERE email = :email', { replacements: { email }, type: QueryTypes.SELECT }) // GT:JS-SQLI-S1|safe|CWE-89|replacements|cross-file,async
}
