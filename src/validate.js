const { Router } = require("express")
const { rules } = require("./rules")

const router = Router()

router.post("/validate", async (req, res) => {
  const { payload, url, headers } = req.body
  if (payload === undefined || url === undefined || headers === undefined) {
    return res.status(400).json({
      valid: false,
      errors: ["Missing required fields: payload, url, headers"],
    })
  }

  const timeoutMs = parseInt(process.env.VALIDATION_TIMEOUT_MS, 10)
  const TIMEOUT_MS = Number.isNaN(timeoutMs) ? 30_000 : timeoutMs
  const timeoutPromise =
    TIMEOUT_MS <= 0
      ? Promise.reject(new Error("timeout"))
      : new Promise((_, reject) =>
          setTimeout(() => reject(new Error("timeout")), TIMEOUT_MS)
        )

  const validatePromise = (async () => {
    const errors = rules.flatMap((rule) => rule.validate({ payload, url, headers }))
    return errors
  })()

  try {
    const errors = await Promise.race([timeoutPromise, validatePromise])
    if (errors.length > 0) {
      return res.status(200).json({ valid: false, errors })
    }
    return res.status(200).json({ valid: true, errors: [] })
  } catch (err) {
    if (err.message === "timeout") {
      return res
        .status(408)
        .json({ valid: false, errors: ["Validation timed out"] })
    }
    return res
      .status(500)
      .json({ valid: false, errors: ["Internal server error"] })
  }
})

module.exports = router
