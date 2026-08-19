/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import net from 'node:net'
import dns from 'node:dns'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateIPv4 (ip: string): boolean {
  const parts = ip.split('.').map(Number)
  if (parts.length !== 4 || parts.some(isNaN)) {
    return true // Block invalid/malformed IPv4
  }
  const [p0, p1, p2, p3] = parts

  // 127.0.0.0/8 (Loopback)
  if (p0 === 127) return true
  // 10.0.0.0/8 (Private)
  if (p0 === 10) return true
  // 172.16.0.0/12 (Private)
  if (p0 === 172 && p1 >= 16 && p1 <= 31) return true
  // 192.168.0.0/16 (Private)
  if (p0 === 192 && p1 === 168) return true
  // 169.254.0.0/16 (Link-local)
  if (p0 === 169 && p1 === 254) return true
  // 0.0.0.0/8 (Broadcast/Local)
  if (p0 === 0) return true
  // Multicast / Reserved: 224.0.0.0/4 and 240.0.0.0/4 (meaning 224-255)
  if (p0 >= 224) return true

  return false
}

function parseIPv6ToBlocks (ip: string): number[] | null {
  const normalized = ip.toLowerCase().trim()
  const parts = normalized.split(':')
  if (parts.length < 3 || parts.length > 9) return null

  // If there's an IPv4 part at the end, convert it
  const lastPart = parts[parts.length - 1]
  if (net.isIPv4(lastPart)) {
    const ipv4Parts = lastPart.split('.').map(Number)
    const high = (ipv4Parts[0] << 8) + ipv4Parts[1]
    const low = (ipv4Parts[2] << 8) + ipv4Parts[3]
    parts[parts.length - 1] = high.toString(16)
    parts.push(low.toString(16))
  }

  const doubleColonIndex = normalized.indexOf('::')
  let blocks: number[] = []

  if (doubleColonIndex !== -1) {
    const leftParts = normalized.slice(0, doubleColonIndex).split(':').filter(p => p !== '')
    const rightParts = normalized.slice(doubleColonIndex + 2).split(':').filter(p => p !== '')

    const lastRightPart = rightParts[rightParts.length - 1]
    if (lastRightPart !== undefined && net.isIPv4(lastRightPart)) {
      const ipv4Parts = lastRightPart.split('.').map(Number)
      const high = (ipv4Parts[0] << 8) + ipv4Parts[1]
      const low = (ipv4Parts[2] << 8) + ipv4Parts[3]
      rightParts[rightParts.length - 1] = high.toString(16)
      rightParts.push(low.toString(16))
    }

    const missingCount = 8 - (leftParts.length + rightParts.length)
    const middleBlocks = Array(missingCount).fill(0)

    const leftBlocks = leftParts.map(p => parseInt(p, 16))
    const rightBlocks = rightParts.map(p => parseInt(p, 16))

    blocks = [...leftBlocks, ...middleBlocks, ...rightBlocks]
  } else {
    if (parts.length !== 8) return null
    blocks = parts.map(p => parseInt(p, 16))
  }

  if (blocks.some(isNaN) || blocks.length !== 8) return null
  return blocks
}

function isPrivateIPv6Blocks (blocks: number[]): boolean {
  // Loopback ::1
  if (blocks[0] === 0 && blocks[1] === 0 && blocks[2] === 0 && blocks[3] === 0 &&
      blocks[4] === 0 && blocks[5] === 0 && blocks[6] === 0 && blocks[7] === 1) {
    return true
  }
  // Unspecified ::
  if (blocks[0] === 0 && blocks[1] === 0 && blocks[2] === 0 && blocks[3] === 0 &&
      blocks[4] === 0 && blocks[5] === 0 && blocks[6] === 0 && blocks[7] === 0) {
    return true
  }
  // ULA fc00::/7
  if ((blocks[0] & 0xfe00) === 0xfc00) {
    return true
  }
  // Link-local fe80::/10
  if ((blocks[0] & 0xffc0) === 0xfe80) {
    return true
  }
  // IPv4-mapped IPv6 address (::ffff:0:0/96)
  if (blocks[0] === 0 && blocks[1] === 0 && blocks[2] === 0 && blocks[3] === 0 &&
      blocks[4] === 0 && blocks[5] === 0xffff) {
    const p0 = blocks[6] >> 8
    const p1 = blocks[6] & 0xff
    const p2 = blocks[7] >> 8
    const p3 = blocks[7] & 0xff

    if (p0 === 127) return true
    if (p0 === 10) return true
    if (p0 === 172 && p1 >= 16 && p1 <= 31) return true
    if (p0 === 192 && p1 === 168) return true
    if (p0 === 169 && p1 === 254) return true
    if (p0 === 0) return true
    if (p0 >= 224) return true
  }
  return false
}

async function isSafeUrl (urlStr: string): Promise<boolean> {
  try {
    const parsedUrl = new URL(urlStr)
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return false
    }

    let hostname = parsedUrl.hostname
    if (hostname.startsWith('[') && hostname.endsWith(']')) {
      hostname = hostname.slice(1, -1)
    }

    if (hostname.toLowerCase() === 'localhost' || hostname.toLowerCase().endsWith('.localhost')) {
      return false
    }

    let ips: string[] = []
    try {
      const addresses = await dns.promises.lookup(hostname, { all: true })
      ips = addresses.map((addr: any) => addr.address)
    } catch (err) {
      return false
    }

    for (const ip of ips) {
      if (net.isIPv4(ip)) {
        if (isPrivateIPv4(ip)) return false
      } else if (net.isIPv6(ip)) {
        const blocks = parseIPv6ToBlocks(ip)
        if (blocks === null || isPrivateIPv6Blocks(blocks)) return false
      } else {
        return false
      }
    }

    return true
  } catch (e) {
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
        try {
          if (!(await isSafeUrl(url))) {
            throw new Error('Blocked SSRF attempt to unsafe URL')
          }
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
            if (await isSafeUrl(url)) {
              const user = await UserModel.findByPk(loggedInUser.data.id)
              await user?.update({ profileImage: url })
              logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
            } else {
              logger.warn(`Blocked SSRF attempt to unsafe URL: ${url}`)
            }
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
