/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function isSafeInput (input: string): boolean {
  // Check for unicode/hex/octal escapes to prevent obfuscation
  if (/\\u/i.test(input) || /\\x/i.test(input) || /\\[0-7]/.test(input)) {
    return false
  }

  // Check for backticks
  if (input.includes('`')) {
    return false
  }

  const dangerousPatterns = [
    /\bconstructor\b/i,
    /\b__proto__\b/i,
    /\bprototype\b/i,
    /\bprocess\b/i,
    /\brequire\b/i,
    /\bglobal\b/i,
    /\bglobalThis\b/i,
    /\bfunction\b/i,
    /\beval\b/i,
    /\bexec\b/i,
    /\bspawn\b/i,
    /\bchild_process\b/i,
    /\breflect\b/i,
    /\bproxy\b/i,
    /\bmainModule\b/i,
    /\bimport\b/i,
    /\bfromCharCode\b/i,
    /\bfromCodePoint\b/i,
    /\bcharCodeAt\b/i,
    /\bcodePointAt\b/i,
    /\batob\b/i,
    /\bbtoa\b/i,
    /\bunescape\b/i,
    /\bescape\b/i,
    /\bdecodeURI\b/i,
    /\bdecodeURIComponent\b/i,
    /\bencodeURI\b/i,
    /\bencodeURIComponent\b/i,
    /\bobject\b/i,
    /\bvalues\b/i,
    /\bentries\b/i,
    /\bgetOwnPropertyNames\b/i,
    /\bgetOwnPropertyDescriptors\b/i,
    /\bgetOwnPropertySymbols\b/i,
    /\bgetPrototypeOf\b/i,
    /\bdefineProperties\b/i,
    /\bdefineProperty\b/i,
    /\bkeys\b/i,
    /\bownKeys\b/i,
    /\bregexp\b/i,
    /\bin\b/i,
    /\bof\b/i,
    /\bsetTimeout\b/i,
    /\bsetInterval\b/i,
    /\bsetImmediate\b/i
  ]

  for (const pattern of dangerousPatterns) {
    if (pattern.test(input)) {
      return false
    }
  }

  return true
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      if (typeof orderLinesData === 'string' && !isSafeInput(orderLinesData)) {
        res.status(400)
        next(new Error('Blocked for security reasons: possible sandbox escape detected.'))
        return
      }
      try {
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
