/**
 * API Key Authentication Middleware
 *
 * Research preview uses a simple bearer token scheme.
 * Keys are loaded from the FREEMODE_API_KEYS environment variable
 * (comma-separated list) or a single FREEMODE_API_KEY.
 *
 * If neither is set, auth is disabled (open access for local dev).
 */

import type { Request, Response, NextFunction } from 'express'
import { timingSafeEqual, createHash } from 'crypto'

const isProduction = process.env.NODE_ENV === 'production'

function safeEqual(a: string, b: string): boolean {
  return timingSafeEqual(
    createHash('sha256').update(a).digest(),
    createHash('sha256').update(b).digest(),
  )
}

function getValidKeys(): Set<string> | null {
  const multi = process.env.FREEMODE_API_KEYS
  if (multi) {
    return new Set(multi.split(',').map(k => k.trim()).filter(Boolean))
  }
  const single = process.env.FREEMODE_API_KEY
  if (single) {
    return new Set([single.trim()])
  }
  return null // Auth disabled
}

export function apiKeyAuth(req: Request, res: Response, next: NextFunction): void {
  const validKeys = getValidKeys()

  // No keys: local dev stays open, production fails closed.
  if (!validKeys) {
    if (isProduction) {
      res.status(503).json({ error: 'Server misconfigured: FREEMODE_API_KEYS is not set' })
      return
    }
    ;(req as any).apiKeyId = 'anonymous'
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
  const matched = Array.from(validKeys).some(valid => safeEqual(key, valid))
  if (!matched) {
    res.status(403).json({ error: 'Invalid API key' })
    return
  }

  // Bucket id: hash, never raw key material
  ;(req as any).apiKeyId = createHash('sha256').update(key).digest('hex').slice(0, 16)
  next()
}
