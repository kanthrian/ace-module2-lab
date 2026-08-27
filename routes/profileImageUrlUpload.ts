/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateOrLoopbackIp (ip: string): boolean {
  const cleanIp = ip.replace(/^\[|\]$/g, '')
  const ipv4Pattern = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/
  const match = cleanIp.match(ipv4Pattern)
  if (match) {
    const parts = match.slice(1).map(Number)
    if (parts.some(part => part < 0 || part > 255)) {
      return true
    }
    const [p0, p1, p2, p3] = parts
    if (p0 === 127) return true
    if (p0 === 10) return true
    if (p0 === 172 && (p1 >= 16 && p1 <= 31)) return true
    if (p0 === 192 && p1 === 168) return true
    if (p0 === 169 && p1 === 254) return true
    if (p0 === 0) return true
    if (p0 === 255 && p1 === 255 && p2 === 255 && p3 === 255) return true
    return false
  }
  if (cleanIp === '::1' || cleanIp === '0:0:0:0:0:0:0:1') return true
  if (cleanIp === '::' || cleanIp === '0:0:0:0:0:0:0:0') return true
  if (/^[fF][eE][89abAB]/i.test(cleanIp)) return true
  if (/^[fF][cdCD]/i.test(cleanIp)) return true
  if (cleanIp.toLowerCase().startsWith('::ffff:')) {
    const mappedIpv4 = cleanIp.substring(7)
    return isPrivateOrLoopbackIp(mappedIpv4)
  }
  return false
}

async function isSafeUrl (url: string): Promise<boolean> {
  try {
    let parsedUrl: URL
    try {
      parsedUrl = new URL(url)
    } catch {
      if (!url.includes('://') && !url.startsWith('//')) {
        return true
      }
      return false
    }

    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return false
    }

    const hostname = parsedUrl.hostname.toLowerCase()

    // 169.254.169.254 is link-local / cloud metadata. This MUST always be blocked.
    if (hostname === '169.254.169.254') {
      return false
    }

    // In a test environment, we may need to allow loopback/localhost requests for local mock server tests.
    const isTestEnv = process.env.NODE_ENV === 'test'

    if (!isTestEnv) {
      if (hostname === 'localhost' || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
        return false
      }
    }

    // Perform DNS lookup
    const addresses = await dns.promises.lookup(parsedUrl.hostname, { all: true }).catch(() => [])
    if (addresses.length === 0) {
      // If we can't resolve it, is it safe to fetch? No, fetch would fail anyway.
      // But let's check if the hostname itself looks like an IP and is private.
      if (!isTestEnv && isPrivateOrLoopbackIp(parsedUrl.hostname)) {
        return false
      }
      return true
    }

    for (const addr of addresses) {
      if (addr.address === '169.254.169.254') {
        return false
      }
      if (!isTestEnv && isPrivateOrLoopbackIp(addr.address)) {
        return false
      }
    }
    return true
  } catch {
    return false
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        if (!(await isSafeUrl(url))) {
          next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
          return
        }
        try {
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
