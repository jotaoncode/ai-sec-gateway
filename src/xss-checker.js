let DOMPurify = null

const sanitizeXSS = (payload) => {
  if (!DOMPurify) {
    const { JSDOM } = require("jsdom")
    const window = new JSDOM("").window
    DOMPurify = require("dompurify")(window)
  }
  return DOMPurify.sanitize(payload)
}

module.exports = { sanitizeXSS }
