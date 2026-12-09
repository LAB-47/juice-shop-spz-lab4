/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'

export function performRedirect () {
  return ({ query }: Request, res: Response, next: NextFunction) => {
    const toUrl: string = typeof query.to === 'string' ? query.to : ''
    const allowedTarget = Array.from(security.redirectAllowlist).find((allowedUrl) => {
      try {
        const parsedTarget = new URL(toUrl)
        const parsedAllowed = new URL(allowedUrl)
        return parsedTarget.origin === parsedAllowed.origin && parsedTarget.href.startsWith(parsedAllowed.href)
      } catch {
        return false
      }
    })
    if (allowedTarget) {
      res.redirect(allowedTarget)
    } else {
      res.status(406)
      next(new Error('Unrecognized target URL for redirect'))
    }
  }
}

function isUnintendedRedirect (toUrl: string) {
  let unintended = true
  for (const allowedUrl of security.redirectAllowlist) {
    unintended = unintended && !toUrl.startsWith(allowedUrl)
  }
  return unintended
}
