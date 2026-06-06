const { sanitizeXSS } = require("./xss-checker")
const sanitizeHtml = require("sanitize-html")
const jwt = require("jsonwebtoken")

let jwtSecret = null

const setJwtSecret = (secret) => {
  jwtSecret = secret
}

const rules = [
  {
    name: "xssDetection",
    validate: ({ payload }) => {
      if (!payload) return []
      const sanitized = sanitizeXSS(payload)
      if (sanitized !== payload) {
        return ["Body contains potentially malicious JavaScript/XSS content"]
      }
      return []
    },
  },
  {
    name: "sqlInjection",
    validate: ({ payload }) => {
      if (!payload) return []
      const sqlPatterns = [
        /;\s*DROP\s+TABLE\s+\w+/i,
        /;\s*TRUNCATE\s+TABLE\s+\w+/i,
        /;\s*UPDATE\s+TABLE\s+\w+/i,
      ]
      const detected = sqlPatterns.find((pattern) => pattern.test(payload))
      if (detected) {
        return ["Body contains SQL injection pattern"]
      }
      return []
    },
  },
  {
    name: "htmlInjection",
    validate: ({ payload }) => {
      if (!payload) return []
      const sanitized = sanitizeHtml(payload, {
        allowedTags: [],
        allowedAttributes: {},
      })
      if (sanitized !== payload) {
        return ["Body contains HTML injection content"]
      }
      return []
    },
  },
  {
    name: "jwtValidation",
    validate: ({ headers }) => {
      const auth = headers?.authorization || headers?.Authorization || ""
      if (!auth.startsWith("Bearer ")) {
        return ["Missing Bearer token in headers"]
      }
      const token = auth.substring(7)
      if (!token) {
        return ["Bearer token is empty"]
      }
      try {
        jwt.verify(token, jwtSecret)
        return []
      } catch (err) {
        return [`Invalid JWT token: ${err.message}`]
      }
    },
  },
]

module.exports = { rules, setJwtSecret }
