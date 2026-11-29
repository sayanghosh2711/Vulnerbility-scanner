import { DataTypes, Sequelize } from 'sequelize'

export const sequelize = new Sequelize({ dialect: 'sqlite', storage: 'data/app.sqlite' })

export const User = sequelize.define('User', {
  email: DataTypes.STRING,
  password: DataTypes.STRING,
  username: DataTypes.STRING,
  role: DataTypes.STRING
})

export const Product = sequelize.define('Product', {
  name: DataTypes.STRING,
  description: DataTypes.STRING,
  price: DataTypes.DECIMAL
})

export const Basket = sequelize.define('Basket', {
  UserId: DataTypes.INTEGER
})
