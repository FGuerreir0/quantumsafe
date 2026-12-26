// Exclude patterns, gitignore-style:
//
//   vendor            no slash: matches a file or folder with that name at any depth
//   *_test.go         same, with wildcards
//   src/generated     with a slash: anchored to the base folder; a folder excludes everything in it
//   src/**/fixtures   ** crosses folders, * and ? stay inside one
//   *.{pem,key}       braces for alternatives
//
// Anchored patterns are relative to a base folder (the config file's folder, or the working
// directory for --exclude). As in .gitignore, a leading slash (or ./) anchors to that folder too;
// filesystem-absolute patterns are not supported.

import path from 'node:path'

const toPosix = (p: string) => p.split(path.sep).join('/')
const CASE_INSENSITIVE = process.platform === 'win32' || process.platform === 'darwin'

/** Escapes the characters globs give a meaning to, so a literal path can prefix a pattern. */
function escapeGlob(s: string): string {
  return s.replace(/[*?[\]{}\\]/g, c => '\\' + c)
}

/** The regex source for one glob, matching a whole path with forward slashes. */
export function globSource(glob: string): string {
  let out = ''
  let braces = 0
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i]
    if (c === '\\' && i + 1 < glob.length) {
      out += glob[++i].replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    } else if (c === '*') {
      if (glob[i + 1] === '*') {
        const atStart = i === 0 || glob[i - 1] === '/'
        const atEnd = i + 2 === glob.length
        if (atStart && glob[i + 2] === '/') { out += '(?:.*/)?'; i += 2 }       // **/ → zero or more folders
        else if (atEnd && glob[i - 1] === '/') { out = out.slice(0, -1) + '(?:/.*)?'; i += 1 } // /** → anything inside
        else { out += '.*'; i += 1 }
      } else {
        out += '[^/]*'
      }
    } else if (c === '?') {
      out += '[^/]'
    } else if (c === '[') {
      const end = glob.indexOf(']', i + 1)
      if (end === -1) { out += '\\['; continue }
      const body = glob.slice(i + 1, end).replace(/^!/, '^').replace(/\\/g, '\\\\')
      out += `[${body}]`
      i = end
    } else if (c === '{') {
      braces++
      out += '(?:'
    } else if (c === '}' && braces > 0) {
      braces--
      out += ')'
    } else if (c === ',' && braces > 0) {
      out += '|'
    } else {
      out += c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    }
  }
  return out + ')'.repeat(braces)
}

/** Whether a pattern is tied to a folder (contains a slash before its end) or matches names anywhere. */
function isAnchored(pattern: string): boolean {
  return pattern.replace(/\/+$/, '').includes('/')
}

/** Tests a file or folder: its absolute path and its path relative to the scanned root. */
export type ExcludeMatcher = (absPath: string, relPath: string) => boolean

/**
 * Compiles exclude patterns. Anchored ones are resolved against `base`; a match on any
 * parent folder excludes the file too.
 */
export function compileExclude(patterns: string[], base: string): ExcludeMatcher {
  const flags = CASE_INSENSITIVE ? 'i' : ''
  const names: RegExp[] = []
  const anchored: RegExp[] = []
  // Without the trailing slash a filesystem root has
  const basePosix = escapeGlob(toPosix(path.resolve(base)).replace(/\/$/, ''))
  for (const raw of patterns) {
    const p = raw.trim().replace(/\\/g, '/').replace(/^(?:\.\/)+/, '/')
    if (!p || p.startsWith('#')) continue
    if (!isAnchored(p)) {
      names.push(new RegExp(`^(?:${globSource(p.replace(/\/+$/, ''))})$`, flags))
      continue
    }
    const full = `${basePosix}/${p.replace(/^\//, '')}`
    anchored.push(new RegExp(`^(?:${globSource(full.replace(/\/+$/, ''))})$`, flags))
  }
  if (names.length === 0 && anchored.length === 0) return () => false

  return (absPath, relPath) => {
    const segments = toPosix(relPath).split('/').filter(Boolean)
    if (names.length && segments.some(s => names.some(r => r.test(s)))) return true
    if (anchored.length === 0) return false
    // The file itself and every folder above it, as absolute paths
    const abs = toPosix(absPath)
    const parts = abs.split('/')
    for (let i = parts.length; i > 0; i--) {
      const candidate = parts.slice(0, i).join('/')
      if (anchored.some(r => r.test(candidate))) return true
    }
    return false
  }
}
