import express from "express"
import fetch from "node-fetch"
import jwt from "jsonwebtoken"

const app = express()

const {
  CLIENT_ID,
  CLIENT_SECRET,
  JWT_SECRET,
  APP_URL
} = process.env

const DISCORD_API = "https://discord.com/api"

// Login entry point
app.get("/login", (req, res) => {
  const redirect = req.query.redirect
  if (!redirect) return res.status(400).send("Missing redirect")

  const state = Buffer.from(redirect).toString("base64url")

  const authUrl =
    `https://discord.com/oauth2/authorize` +
    `?response_type=code` +
    `&client_id=${CLIENT_ID}` +
    `&scope=identify%20email` +
    `&redirect_uri=${encodeURIComponent(`${APP_URL}/callback`)}` +
    `&state=${state}`

  res.redirect(authUrl)
})

// Discord callback
app.get("/callback", async (req, res) => {
  const { code, state } = req.query
  if (!code || !state) return res.status(400).send("Invalid callback")

  const redirect = Buffer.from(state, "base64url").toString()

  // Exchange code for access token
  const tokenRes = await fetch(`${DISCORD_API}/oauth2/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: CLIENT_ID,
      client_secret: CLIENT_SECRET,
      grant_type: "authorization_code",
      code,
      redirect_uri: `${APP_URL}/callback`
    })
  })

  const token = await tokenRes.json()
  if (!token.access_token) {
    return res.status(401).send("Discord OAuth failed")
  }

  // Fetch Discord user
  const userRes = await fetch(`${DISCORD_API}/users/@me`, {
    headers: { Authorization: `Bearer ${token.access_token}` }
  })

  const user = await userRes.json()

  // Issue JWT
  const jwtToken = jwt.sign(
    {
      discord_id: user.id,
      username: user.username,
      email: user.email
    },
    JWT_SECRET,
    { expiresIn: "1h" }
  )

  // Redirect back to InfinityFree
  res.redirect(`${redirect}?token=${jwtToken}`)
})

app.listen(3000, () => console.log("Render auth server running"))
