/**
 * Copyright (c) 2026-present, The Dash Core developers
 * SPDX-License-Identifier: MIT
 * See the accompanying file LICENSE or https://opensource.org/license/MIT
 *
 * @description Provides the source text the extractor does not expand.
 */

/**
 * Holds if `line` in `file` contains look-out keywords.
 *
 * `content` is the trimmed source text. File paths are relative to the
 * repository root. `lint_codeql.py` writes the rows before each run.
 */
extensible predicate sourceLineContent(string file, int line, string content);
