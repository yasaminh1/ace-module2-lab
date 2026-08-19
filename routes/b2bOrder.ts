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

function isSafeInput (orderLinesData: any): boolean {
  const str = typeof orderLinesData === 'string' ? orderLinesData : JSON.stringify(orderLinesData || '')

  // 1. Block backslash to prevent any character/unicode escaping
  if (str.includes('\\')) {
    return false
  }

  // 2. Block known dangerous keywords/properties (case-sensitive like Function class constructor, Reflect, Proxy, Object)
  const caseSensitiveRegex = /\b(Function|Reflect|Proxy|Object)\b/
  if (caseSensitiveRegex.test(str)) {
    return false
  }

  // 3. Block known dangerous keywords/properties (case-insensitive)
  const caseInsensitiveRegex = /\b(constructor|prototype|__proto__|process|global|require|module|eval|exec|spawn|child_process|import|dgram|fs|os|path)\b/i
  if (caseInsensitiveRegex.test(str)) {
    return false
  }

  // 4. Strip all comments
  const strippedComments = str
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\/\/.*/g, '')

  // 5. Strip all string and template literals to avoid false positives on bracket character '[' inside strings
  const stripped = strippedComments
    .replace(/"[^"\\]*"/g, '')
    .replace(/'[^'\\]*'/g, '')
    .replace(/`[^`\\]*`/g, '')

  // 6. Block bracket property access by ensuring no '[' is preceded by an expression/identifier character
  const bracketAccessRegex = /([a-zA-Z0-9_$\]\)\}"'`])\s*\[/
  if (bracketAccessRegex.test(stripped)) {
    return false
  }

  return true
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      if (!isSafeInput(orderLinesData)) {
        next(new Error('Dangerous input detected.'))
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
