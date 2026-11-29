import { MongoClient } from 'mongodb'

const client = new MongoClient(process.env.MONGO_URL ?? 'mongodb://localhost:27017')

export const reviews = client.db('shop').collection('reviews')
