import express from 'express'
import multer from 'multer'

import * as security from './lib/insecurity'
import { adminPanel, deleteUser } from './routes/admin'
import { createB2bOrder, createB2bOrderV2 } from './routes/b2bOrder'
import { retrieveBasket, retrieveBasketV2 } from './routes/basket'
import { convertImage, pingHost, pingHostV2 } from './routes/diagnostics'
import { serveFile, serveFileV2 } from './routes/fileServer'
import { handleComplaintUpload, handleXmlImport, handleXmlUploadV2 } from './routes/fileUpload'
import { login } from './routes/login'
import { requestPasswordReset } from './routes/passwordReset'
import { notifyWebhook, profileImageUrlUpload, profileImageUrlUploadV2, updateUsername } from './routes/profile'
import { likeReview, showReviews, showReviewsV2 } from './routes/reviews'
import { searchProducts, searchProductsV2, sortedProducts } from './routes/search'
import { greeting, profileJson, profilePage } from './routes/userProfile'

const app = express()
const upload = multer({ storage: multer.memoryStorage() })

app.use(express.json())
app.use(express.text({ type: 'application/xml' }))

app.post('/rest/user/login', login())
app.post('/rest/user/reset-password', requestPasswordReset())
app.get('/rest/products/search', searchProducts())
app.get('/rest/products/search2', searchProductsV2())
app.get('/rest/products/sorted', sortedProducts())
app.get('/rest/products/:id/reviews', showReviews())
app.get('/rest/products/:id/reviews2', showReviewsV2())
app.post('/rest/products/reviews', security.isAuthorized(), likeReview())

app.get('/rest/basket/:id', security.isAuthorized(), retrieveBasket())
app.get('/rest/basket2/:id', security.isAuthorized(), retrieveBasketV2())
app.delete('/api/Users/:id', deleteUser()) // GT:JS-AC-02|vuln|CWE-862|logic|
app.get('/rest/admin/panel', adminPanel())

app.post('/profile/image/url', security.isAuthorized(), profileImageUrlUpload())
app.post('/profile/image/url2', security.isAuthorized(), profileImageUrlUploadV2())
app.post('/profile/username', security.isAuthorized(), updateUsername())
app.post('/profile/webhook', security.isAuthorized(), notifyWebhook())
app.get('/profile', profilePage())
app.get('/profile/greeting', greeting())
app.get('/profile.json', profileJson())

app.post('/b2b/v2/orders', security.isAuthorized(), createB2bOrder())
app.post('/b2b/v3/orders', security.isAuthorized(), createB2bOrderV2())
app.post('/file-upload', upload.single('file'), handleComplaintUpload())
app.post('/file-upload/xml', upload.single('file'), handleXmlUploadV2())
app.post('/import/xml', handleXmlImport())
app.get('/ftp/:file', serveFile())
app.get('/ftp2/:file', serveFileV2())

app.get('/diagnostics/ping', security.isAuthorized(), pingHost())
app.get('/diagnostics/ping2', security.isAuthorized(), pingHostV2())
app.post('/diagnostics/convert', security.isAuthorized(), convertImage())

app.listen(3000)
