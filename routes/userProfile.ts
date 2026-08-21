/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { AllHtmlEntities as Entities } from 'html-entities'
import config from 'config'
import fs from 'node:fs/promises'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { themes } from '../views/themes/themes'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'

const entities = new Entities()

function favicon () {
  return utils.extractFilename(config.get('application.favicon'))
}

function isSafeInput (input: string): boolean {
  // Check for unicode/hex/octal escapes to prevent obfuscation
  if (/\\u/i.test(input) || /\\x/i.test(input) || /\\\\[0-7]/.test(input)) {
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

export function getUserProfile () {
  return async (req: Request, res: Response, next: NextFunction) => {
    let template: string
    try {
      template = await fs.readFile('views/userProfile.pug', { encoding: 'utf-8' })
    } catch (err) {
      next(err)
      return
    }

    const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
    if (!loggedInUser) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress)); return
    }

    let user: UserModel | null
    try {
      user = await UserModel.findByPk(loggedInUser.data.id)
    } catch (error) {
      next(error)
      return
    }

    if (!user) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
      return
    }

    let username = user.username

    if (username?.match(/#{(.*)}/) !== null && utils.isChallengeEnabled(challenges.usernameXssChallenge)) {
      req.app.locals.abused_ssti_bug = true
      const code = username?.substring(2, username.length - 1)
      try {
        if (!code) {
          throw new Error('Username is null')
        }
        if (!isSafeInput(code)) {
          throw new Error('Unsafe SSTI payload')
        }
        username = safeEval(code)
      } catch (err) {
        username = '\\\\' + username
      }
    } else {
      username = '\\\\' + username
    }

    const themeKey = config.get<string>('application.theme') as keyof typeof themes
    const theme = themes[themeKey] || themes['bluegrey-lightgreen']

    if (username) {
      template = template.replace(/_username_/g, username)
    }
    template = template.replace(/_emailHash_/g, security.hash(user?.email))
    template = template.replace(/_title_/g, entities.encode(config.get<string>('application.name')))
    template = template.replace(/_favicon_/g, favicon())
    template = template.replace(/_bgColor_/g, theme.bgColor)
    template = template.replace(/_textColor_/g, theme.textColor)
    template = template.replace(/_navColor_/g, theme.navColor)
    template = template.replace(/_primLight_/g, theme.primLight)
    template = template.replace(/_primDark_/g, theme.primDark)
    template = template.replace(/_logo_/g, utils.extractFilename(config.get('application.logo')))

    try {
      const pug = (await import('pug')).default
      const fn = pug.compile(template)
      const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`

      challengeUtils.solveIf(challenges.usernameXssChallenge, () => {
        return username && user?.profileImage.match(/;[ ]*script-src(.)*'unsafe-inline'/g) !== null && utils.contains(username, '<script>alert(`xss`)</script>')
      })

      res.set({
        'Content-Security-Policy': CSP
      })

      res.send(fn(user))
    } catch (err) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
    }
  }
}
