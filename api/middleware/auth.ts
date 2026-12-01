/**
 * API Key Authentication Middleware
 *
 * Research preview uses a simple bearer token scheme.
 * Keys are loaded from the FREEMODE_API_KEYS environment variable
 * (comma-separated list) or a single FREEMODE_API_KEY.
 *
 * If neither is set, auth is disabled for LOCAL DEV only. In production
 * (NODE_ENV=production) a missing key set fails closed: every API call gets
 * 503 instead of silently borrowing the server's upstream credentials.
 *
 * After authentication, the request is annotated with:
 *   - req.apiKeyId  — hashed key for rate-limit bucketing
 *   - req.tier      — resolved tier (free/pro/enterprise)
 *   - req.tierConfig — full tier configuration object
 */

import type { Request, Response, NextFunction } from 'express'
import { timingSafeEqual, createHash } from 'crypto'
import { resolveTier, getTierConfig } from '../lib/tiers'

function getValidKeys(): string[] | null {
  const multi = process.env.FREEMODE_API_KEYS
  if (multi) {
    const keys = multi.split(',').map(k => k.trim()).filter(Boolean)
    if (keys.length > 0) return keys
  }
  const single = process.env.FREEMODE_API_KEY
  if (single) {
    return [single.trim()]
  }
  return null // Auth disabled
}

/** Constant-time comparison of two strings (prevents timing attacks). */
function safeEqual(a: string, b: string): boolean {
  // Hash both inputs to fixed-length buffers so we never leak key length
  // via early return on length mismatch.
  const hashA = createHash('sha256').update(a).digest()
  const hashB = createHash('sha256').update(b).digest()
  return timingSafeEqual(hashA, hashB)
}

/** Hash a key for safe use as a rate-limit bucket identifier. */
function hashKey(key: string): string {
  return createHash('sha256').update(key).digest('hex').slice(0, 16)
}

export const isProduction = process.env.NODE_ENV === 'production'

// H-1: production without keys is a misconfiguration, not "open mode"
if (!getValidKeys()) {
  if (isProduction) {
    console.error(
      '[freemode] FATAL: no FREEMODE_API_KEYS / FREEMODE_API_KEY in production. ' +
      'The API fails closed (503) until a key is configured.',
    )
  } else {
    console.warn(
      '[freemode] WARNING: No API keys configured. Auth is disabled — local dev only.',
    )
  }
}

export function apiKeyAuth(req: Request, res: Response, next: NextFunction): void {
  const validKeys = getValidKeys()

  // If no keys configured: local dev stays open, production fails closed.
  if (!validKeys) {
    if (isProduction) {
      res.status(503).json({
        error: 'Server misconfigured: FREEMODE_API_KEYS is not set',
      })
      return
    }
    req.apiKeyId = 'anonymous'
    const tier = resolveTier(null)
    req.tier = tier
    req.tierConfig = getTierConfig(tier)
    next()
    return
  }

  const authHeader = req.headers.authorization
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({
      error: 'Missing or invalid Authorization header. Use: Bearer <your-api-key>',
    })
    return
  }

  const key = authHeader.slice(7).trim()

  // C-1: Constant-time comparison to prevent timing attacks
  const match = validKeys.some(valid => safeEqual(key, valid))
  if (!match) {
    res.status(403).json({ error: 'Invalid API key' })
    return
  }

  // H-2: Hash the full key for rate-limit bucketing (never expose raw key material)
  req.apiKeyId = hashKey(key)

  // T-1: Resolve tier from raw key
  const tier = resolveTier(key)
  req.tier = tier
  req.tierConfig = getTierConfig(tier)

  next()
}
