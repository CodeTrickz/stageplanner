const nodemailer = require('nodemailer')
const fs = require('fs')
const path = require('path')

// Load environment variables (from process.env or .env file)
function loadEnv() {
  // First try process.env (Docker Compose sets these)
  if (process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS) {
    return process.env
  }
  
  // Fallback to .env file
  const envPath = path.resolve(__dirname, '..', '.env')
  try {
    const content = fs.readFileSync(envPath, 'utf-8')
    const env = {}
    for (const line of content.split('\n')) {
      const trimmed = line.trim()
      if (!trimmed || trimmed.startsWith('#')) continue
      const eq = trimmed.indexOf('=')
      if (eq === -1) continue
      const key = trimmed.slice(0, eq).trim()
      let value = trimmed.slice(eq + 1).trim()
      // Remove quotes if present
      if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
        value = value.slice(1, -1)
      }
      env[key] = value
    }
    return env
  } catch (err) {
    console.error('Failed to load .env file:', err.message)
    // Try process.env as fallback
    return process.env
  }
}

const env = loadEnv()

const SMTP_HOST = env.SMTP_HOST
const SMTP_PORT = env.SMTP_PORT ? Number.parseInt(env.SMTP_PORT, 10) : 587
const SMTP_SECURE = env.SMTP_SECURE === 'true'
const SMTP_USER = env.SMTP_USER
const SMTP_PASS = env.SMTP_PASS
const MAIL_FROM = env.MAIL_FROM || SMTP_USER

const recipient = process.argv[2] || 'vanhoof.wesley@gmail.com'

if (!SMTP_HOST || !SMTP_USER || !SMTP_PASS) {
  console.error('❌ SMTP configuration incomplete:')
  console.error(`   SMTP_HOST: ${SMTP_HOST || 'MISSING'}`)
  console.error(`   SMTP_USER: ${SMTP_USER || 'MISSING'}`)
  console.error(`   SMTP_PASS: ${SMTP_PASS ? '***SET***' : 'MISSING'}`)
  process.exit(1)
}

console.log('📧 Testing SMTP configuration...')
console.log(`   Host: ${SMTP_HOST}`)
console.log(`   Port: ${SMTP_PORT}`)
console.log(`   Secure: ${SMTP_SECURE}`)
console.log(`   User: ${SMTP_USER}`)
console.log(`   From: ${MAIL_FROM}`)
console.log(`   To: ${recipient}`)
console.log('')

const transporter = nodemailer.createTransport({
  host: SMTP_HOST,
  port: SMTP_PORT,
  secure: SMTP_SECURE,
  auth: {
    user: SMTP_USER,
    pass: SMTP_PASS,
  },
})

async function test() {
  try {
    // Verify connection
    console.log('🔍 Verifying SMTP connection...')
    await transporter.verify()
    console.log('✅ SMTP connection verified\n')

    // Send test email
    console.log('📨 Sending test email...')
    const info = await transporter.sendMail({
      from: MAIL_FROM,
      to: recipient,
      subject: 'Stage Planner: SMTP Test',
      text: `This is a test email from Stage Planner.

If you receive this email, your SMTP configuration is working correctly!

Sent at: ${new Date().toISOString()}
From: ${MAIL_FROM}
To: ${recipient}`,
      html: `
        <h2>Stage Planner: SMTP Test</h2>
        <p>This is a test email from Stage Planner.</p>
        <p><strong>If you receive this email, your SMTP configuration is working correctly!</strong></p>
        <hr>
        <p style="color: #666; font-size: 0.9em;">
          Sent at: ${new Date().toISOString()}<br>
          From: ${MAIL_FROM}<br>
          To: ${recipient}
        </p>
      `,
    })

    console.log('✅ Test email sent successfully!')
    console.log(`   Message ID: ${info.messageId}`)
    console.log(`   Response: ${info.response}`)
    console.log('')
    console.log('📬 Check your inbox at:', recipient)
  } catch (error) {
    console.error('❌ Failed to send test email:')
    console.error('   Error:', error.message)
    if (error.code) {
      console.error('   Code:', error.code)
    }
    if (error.response) {
      console.error('   Response:', error.response)
    }
    if (error.responseCode) {
      console.error('   Response Code:', error.responseCode)
    }
    process.exit(1)
  }
}

test()
