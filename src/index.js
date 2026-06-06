const express = require("express")
const validateRouter = require("./validate")
const { setJwtSecret } = require("./rules")

const NODE_ENV = process.env.NODE_ENV || "production"

let jwtSecret
if (NODE_ENV === "development") {
  jwtSecret = process.env.JWT_SECRET || "cat"
} else {
  jwtSecret = process.env.JWT_SECRET
  if (!jwtSecret) {
    console.error("FATAL: JWT_SECRET environment variable is required in production")
    process.exit(1)
  }
}

setJwtSecret(jwtSecret)

const app = express()
const PORT = process.env.PORT || 3000

app.use(express.json({ limit: "1mb" }))
app.use(validateRouter)

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Gateway validator listening on port ${PORT}`)
  })
}

module.exports = app
