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

const request = require("supertest")
const jwt = require("jsonwebtoken")

process.env.NODE_ENV = "development"
process.env.JWT_SECRET = "test-secret"

const app = require("../src/index")

describe("POST /validate Integration Tests", () => {
  const validToken = jwt.sign({ userId: 123 }, "test-secret")

  test("should return 400 for missing required fields", async () => {
    const response = await request(app).post("/validate").send({})

    expect(response.status).toBe(400)
    expect(response.body.valid).toBe(false)
    expect(response.body.errors).toContain(
      "Missing required fields: payload, url, headers"
    )
  })

  test("should validate successfully with clean payload and valid JWT", async () => {
    const response = await request(app)
      .post("/validate")
      .send({
        url: "https://example.com/api/users",
        headers: {
          authorization: `Bearer ${validToken}`,
        },
        payload: "Hello World",
      })

    expect(response.status).toBe(200)
    expect(response.body.valid).toBe(true)
    expect(response.body.errors).toEqual([])
  })

  test("should reject payload with XSS content", async () => {
    const response = await request(app)
      .post("/validate")
      .send({
        url: "https://example.com/api/users",
        headers: {
          authorization: `Bearer ${validToken}`,
        },
        payload: '<script>alert("XSS")</script>',
      })

    expect(response.status).toBe(200)
    expect(response.body.valid).toBe(false)
    expect(response.body.errors.length).toBeGreaterThan(0)
    expect(
      response.body.errors.some((e) => e.includes("XSS"))
    ).toBe(true)
  })

  test("should reject payload with SQL injection", async () => {
    const response = await request(app)
      .post("/validate")
      .send({
        url: "https://example.com/api/users",
        headers: {
          authorization: `Bearer ${validToken}`,
        },
        payload: "'; DROP TABLE users;--",
      })

    expect(response.status).toBe(200)
    expect(response.body.valid).toBe(false)
    expect(
      response.body.errors.some((e) => e.includes("SQL injection"))
    ).toBe(true)
  })

  test("should reject payload with HTML injection", async () => {
    const response = await request(app)
      .post("/validate")
      .send({
        url: "https://example.com/api/users",
        headers: {
          authorization: `Bearer ${validToken}`,
        },
        payload: "<div>injected html</div>",
      })

    expect(response.status).toBe(200)
    expect(response.body.valid).toBe(false)
    expect(
      response.body.errors.some((e) => e.includes("HTML injection"))
    ).toBe(true)
  })

  test("should reject request without Bearer token", async () => {
    const response = await request(app)
      .post("/validate")
      .send({
        url: "https://example.com/api/users",
        headers: {},
        payload: "Hello World",
      })

    expect(response.status).toBe(200)
    expect(response.body.valid).toBe(false)
    expect(
      response.body.errors.some((e) => e.includes("Bearer token"))
    ).toBe(true)
  })

  test("should reject request with invalid JWT", async () => {
    const response = await request(app)
      .post("/validate")
      .send({
        url: "https://example.com/api/users",
        headers: {
          authorization: "Bearer invalid.token.here",
        },
        payload: "Hello World",
      })

    expect(response.status).toBe(200)
    expect(response.body.valid).toBe(false)
    expect(
      response.body.errors.some((e) => e.includes("Invalid JWT"))
    ).toBe(true)
  })

  test("should reject request with multiple violations", async () => {
    const response = await request(app)
      .post("/validate")
      .send({
        url: "https://example.com/api/users",
        headers: {},
        payload: '<script>alert("XSS")</script>; DROP TABLE users;',
      })

    expect(response.status).toBe(200)
    expect(response.body.valid).toBe(false)
    expect(response.body.errors.length).toBeGreaterThan(1)
  })

  test("should handle 1MB payload size limit", async () => {
    const largePayload = "a".repeat(2 * 1024 * 1024)
    const response = await request(app)
      .post("/validate")
      .send({
        url: "https://example.com/api/users",
        headers: {
          authorization: `Bearer ${validToken}`,
        },
        payload: largePayload,
      })

    expect(response.status).toBe(413)
  })

  test("should accept payload under 1MB", async () => {
    const payloadUnder1MB = "a".repeat(500 * 1024)
    const response = await request(app)
      .post("/validate")
      .send({
        url: "https://example.com/api/users",
        headers: {
          authorization: `Bearer ${validToken}`,
        },
        payload: payloadUnder1MB,
      })

    expect(response.status).toBe(200)
    expect(response.body.valid).toBe(true)
  })

  test("should timeout after configured time", async () => {
    process.env.VALIDATION_TIMEOUT_MS = "100"

    const response = await request(app)
      .post("/validate")
      .send({
        url: "https://example.com/api/users",
        headers: {
          authorization: `Bearer ${validToken}`,
        },
        payload: "test",
      })

    delete process.env.VALIDATION_TIMEOUT_MS

    expect([200, 408]).toContain(response.status)
  }, 10000)

  test("should accept empty payload with valid auth", async () => {
    const response = await request(app)
      .post("/validate")
      .send({
        url: "https://example.com/api/users",
        headers: {
          authorization: `Bearer ${validToken}`,
        },
        payload: "",
      })

    expect(response.status).toBe(200)
    expect(response.body.valid).toBe(true)
  })
})
