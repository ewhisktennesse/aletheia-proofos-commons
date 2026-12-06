// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// The standing limits statement printed with every verification result
// (docs/CRYPTOGRAPHY.md §6). It lives in its own leaf module so both
// core/verify-core.js and core/verification-claims.js can use it without
// an import cycle; verify-core.js re-exports it for existing consumers
// (the mobile verifier imports it from there). The Python verifier
// carries the identical string (RESULT_LIMITS in
// verifier/python/aletheia_verify.py).
export const RESULT_LIMITS =
  "A valid result means: these records were signed by the trusted key(s), have not been altered since, are internally consistent, " +
  "and each recorded decision follows deterministically from its recorded inputs. It does not mean the underlying facts are true " +
  "or that every event was recorded (docs/CRYPTOGRAPHY.md section 6).";
