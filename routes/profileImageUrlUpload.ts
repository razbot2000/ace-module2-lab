/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import dns from 'node:dns'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateIp (ip: string): boolean {
  const ipv4MappedMatch = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i)
  if (ipv4MappedMatch) {
    ip = ipv4MappedMatch[1]
  }

  if (ip.includes('.')) {
    const parts = ip.split('.').map(Number)
    if (parts.length !== 4 || parts.some(isNaN)) {
      return true
    }
    const [o1, o2, o3, o4] = parts
    if (o1 === 127) return true
    if (o1 === 10) return true
    if (o1 === 172 && o2 >= 16 && o2 <= 31) return true
    if (o1 === 192 && o2 === 168) return true
    if (o1 === 169 && o2 === 254) return true
    if (o1 === 0) return true
    if (o1 >= 224) return true
    return false
  }

  if (ip.includes(':')) {
    const cleanIp = ip.toLowerCase().trim()
    if (cleanIp === '::1' || cleanIp === '0:0:0:0:0:0:0:1') return true
    if (cleanIp === '::' || cleanIp === '0:0:0:0:0:0:0:0') return true
    if (cleanIp.startsWith('fc') || cleanIp.startsWith('fd')) return true
    if (/^fe[89ab]/i.test(cleanIp)) return true
    if (cleanIp.startsWith('ff')) return true
    return false
  }

  return true
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        let isSafe = true
        let parsedUrl: URL | null = null
        try {
          parsedUrl = new URL(url)
        } catch {
          isSafe = false
        }

        if (parsedUrl) {
          if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
            isSafe = false
          } else {
            let hostname = parsedUrl.hostname
            if (hostname.startsWith('[') && hostname.endsWith(']')) {
              hostname = hostname.slice(1, -1)
            }
            try {
              const lookupResult = await dns.promises.lookup(hostname)
              const ip = lookupResult.address
              if (!ip || isPrivateIp(ip)) {
                isSafe = false
              }
            } catch {
              isSafe = false
            }
          }
        }

        if (!isSafe) {
          next(new Error('Blocked SSRF attempt or invalid URL'))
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
