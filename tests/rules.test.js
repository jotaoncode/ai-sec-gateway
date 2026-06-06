jest.mock("../src/xss-checker", () => ({
  sanitizeXSS: (payload) => {
    if (/<script[\s\S]*?>[\s\S]*?<\/script>/gi.test(payload)) {
      return ""
    }
    if (/on\w+\s*=\s*["'][^"']*["']/gi.test(payload)) {
      return ""
    }
    return payload
  },
}))

const { rules, setJwtSecret } = require("../src/rules")
const jwt = require("jsonwebtoken")

describe("Security Rules Tests", () => {
  beforeAll(() => {
    setJwtSecret("test-secret-key")
  })

  describe("XSS Detection Rule", () => {
    const xssRule = rules.find((r) => r.name === "xssDetection")

    test("should pass for clean payload", () => {
      const result = xssRule.validate({ payload: "Hello World" })
      expect(result).toEqual([])
    })

    test("should detect XSS with script tag", () => {
      const result = xssRule.validate({
        payload: '<script>alert("XSS")</script>',
      })
      expect(result.length).toBeGreaterThan(0)
      expect(result[0]).toContain("JavaScript/XSS")
    })

    test("should detect XSS with img onerror", () => {
      const result = xssRule.validate({
        payload: '<img src=x onerror="alert(1)">',
      })
      expect(result.length).toBeGreaterThan(0)
    })

    test("should pass for empty payload", () => {
      const result = xssRule.validate({ payload: "" })
      expect(result).toEqual([])
    })

    test("should pass for null payload", () => {
      const result = xssRule.validate({ payload: null })
      expect(result).toEqual([])
    })
  })

  describe("SQL Injection Detection Rule", () => {
    const sqlRule = rules.find((r) => r.name === "sqlInjection")

    test("should pass for clean payload", () => {
      const result = sqlRule.validate({ payload: "SELECT * FROM users" })
      expect(result).toEqual([])
    })

    test("should detect DROP TABLE pattern", () => {
      const result = sqlRule.validate({
        payload: "user'; DROP TABLE users;--",
      })
      expect(result.length).toBeGreaterThan(0)
      expect(result[0]).toContain("SQL injection")
    })

    test("should detect TRUNCATE TABLE pattern", () => {
      const result = sqlRule.validate({
        payload: "; TRUNCATE TABLE logs",
      })
      expect(result.length).toBeGreaterThan(0)
      expect(result[0]).toContain("SQL injection")
    })

    test("should detect UPDATE TABLE pattern", () => {
      const result = sqlRule.validate({
        payload: "; UPDATE TABLE users SET admin=1",
      })
      expect(result.length).toBeGreaterThan(0)
      expect(result[0]).toContain("SQL injection")
    })

    test("should be case insensitive", () => {
      const result = sqlRule.validate({
        payload: "; drop table users",
      })
      expect(result.length).toBeGreaterThan(0)
    })

    test("should pass for empty payload", () => {
      const result = sqlRule.validate({ payload: "" })
      expect(result).toEqual([])
    })
  })

  describe("HTML Injection Detection Rule", () => {
    const htmlRule = rules.find((r) => r.name === "htmlInjection")

    test("should pass for plain text", () => {
      const result = htmlRule.validate({ payload: "Hello World" })
      expect(result).toEqual([])
    })

    test("should detect HTML tags", () => {
      const result = htmlRule.validate({
        payload: "<div>test</div>",
      })
      expect(result.length).toBeGreaterThan(0)
      expect(result[0]).toContain("HTML injection")
    })

    test("should detect dangerous HTML", () => {
      const result = htmlRule.validate({
        payload: '<iframe src="evil.com"></iframe>',
      })
      expect(result.length).toBeGreaterThan(0)
    })

    test("should pass for empty payload", () => {
      const result = htmlRule.validate({ payload: "" })
      expect(result).toEqual([])
    })

    test("should pass for null payload", () => {
      const result = htmlRule.validate({ payload: null })
      expect(result).toEqual([])
    })
  })

  describe("JWT Validation Rule", () => {
    const jwtRule = rules.find((r) => r.name === "jwtValidation")

    test("should fail when no Authorization header", () => {
      const result = jwtRule.validate({ headers: {} })
      expect(result.length).toBeGreaterThan(0)
      expect(result[0]).toContain("Missing Bearer token")
    })

    test("should fail when Bearer token is empty", () => {
      const result = jwtRule.validate({
        headers: { authorization: "Bearer " },
      })
      expect(result.length).toBeGreaterThan(0)
      expect(result[0]).toContain("empty")
    })

    test("should fail for invalid JWT token", () => {
      const result = jwtRule.validate({
        headers: { authorization: "Bearer invalid-token" },
      })
      expect(result.length).toBeGreaterThan(0)
      expect(result[0]).toContain("Invalid JWT token")
    })

    test("should pass for valid JWT token", () => {
      const token = jwt.sign({ userId: 123 }, "test-secret-key")
      const result = jwtRule.validate({
        headers: { authorization: `Bearer ${token}` },
      })
      expect(result).toEqual([])
    })

    test("should handle Authorization with capital A", () => {
      const token = jwt.sign({ userId: 123 }, "test-secret-key")
      const result = jwtRule.validate({
        headers: { Authorization: `Bearer ${token}` },
      })
      expect(result).toEqual([])
    })

    test("should fail for expired JWT token", () => {
      const token = jwt.sign({ userId: 123 }, "test-secret-key", {
        expiresIn: "-1s",
      })
      const result = jwtRule.validate({
        headers: { authorization: `Bearer ${token}` },
      })
      expect(result.length).toBeGreaterThan(0)
      expect(result[0]).toContain("expired")
    })
  })
})
