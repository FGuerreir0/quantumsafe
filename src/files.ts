import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import type { ExcludeMatcher } from './glob'
import type { Lang } from './rules'

/** What a file is, for picking rules. "keys" files only get the PEM / SSH key checks. */
export type FileKind = Lang | 'keys' | 'text'

export const DEFAULT_IGNORE_DIRS = [
  'node_modules', '.git', '.hg', '.svn', 'dist', 'build', 'out', '.next', '.nuxt', '.svelte-kit',
  '.output', 'coverage', '.nyc_output', 'vendor', 'target', 'bin', 'obj', '.gradle', '.idea', '.vscode',
  '__pycache__', '.venv', 'venv', 'env', '.tox', '.mypy_cache', '.pytest_cache', 'Pods', '.dart_tool',
  '.terraform', '.cache', '.turbo', '.parcel-cache', 'bower_components',
]

const LOCKFILES = new Set([
  'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'composer.lock', 'Gemfile.lock',
  'Cargo.lock', 'poetry.lock', 'Pipfile.lock', 'go.sum', 'packages.lock.json', 'pubspec.lock',
])

/** quantumsafe's own files: the config and the baseline list findings, so they would match themselves */
const OWN_FILES = new Set(['quantumsafe.json', 'quantumsafe-baseline.json'])

const BY_EXT: Record<string, FileKind> = {
  '.js': 'js', '.mjs': 'js', '.cjs': 'js', '.jsx': 'js', '.ts': 'js', '.tsx': 'js', '.mts': 'js', '.cts': 'js',
  '.vue': 'js', '.svelte': 'js', '.astro': 'js',
  '.py': 'py', '.pyw': 'py',
  '.go': 'go',
  '.java': 'jvm', '.kt': 'jvm', '.kts': 'jvm', '.scala': 'jvm', '.groovy': 'jvm',
  '.cs': 'cs',
  '.rs': 'rs',
  '.php': 'php',
  '.rb': 'rb',
  '.c': 'c', '.h': 'c', '.cc': 'c', '.cpp': 'c', '.cxx': 'c', '.hpp': 'c', '.hh': 'c', '.hxx': 'c', '.m': 'c', '.mm': 'c', '.ino': 'c',
  '.swift': 'swift',
  '.tf': 'tf', '.tfvars': 'tf', '.hcl': 'tf',
  '.sh': 'shell', '.bash': 'shell', '.zsh': 'shell', '.ps1': 'shell', '.psm1': 'shell', '.bat': 'shell', '.cmd': 'shell',
  '.yml': 'shell', '.yaml': 'shell', '.toml': 'shell', '.json': 'shell', '.mk': 'shell',
  '.conf': 'config', '.cnf': 'config', '.cfg': 'config', '.ini': 'config', '.config': 'config',
  '.pem': 'keys', '.crt': 'keys', '.cer': 'keys', '.key': 'keys', '.pub': 'keys', '.csr': 'keys', '.p8': 'keys',
  '.env': 'text', '.properties': 'text', '.xml': 'text', '.txt': 'text',
}

const BY_NAME: Record<string, FileKind> = {
  'dockerfile': 'shell', 'makefile': 'shell', 'jenkinsfile': 'shell', 'vagrantfile': 'rb',
  'package.json': 'manifest', 'composer.json': 'manifest', 'gemfile': 'manifest', 'go.mod': 'manifest', 'cargo.toml': 'manifest',
  'pyproject.toml': 'manifest', 'pipfile': 'manifest', 'setup.cfg': 'manifest',
  'sshd_config': 'config', 'ssh_config': 'config', 'nginx.conf': 'config', 'httpd.conf': 'config',
  'authorized_keys': 'keys', 'known_hosts': 'keys', 'id_rsa': 'keys', 'id_dsa': 'keys', 'id_ecdsa': 'keys', 'id_ed25519': 'keys',
}

export function fileKind(file: string): FileKind | null {
  const base = path.basename(file)
  const lower = base.toLowerCase()
  if (LOCKFILES.has(base)) return null
  if (OWN_FILES.has(lower)) return 'keys'
  if (/\.min\.(js|css)$/.test(lower) || /\.map$/.test(lower)) return null
  if (BY_NAME[lower]) return BY_NAME[lower]
  if (/^requirements[\w.-]*\.txt$/.test(lower)) return 'manifest'
  if (lower.startsWith('dockerfile')) return 'shell'
  if (lower.startsWith('.env')) return 'text'
  return BY_EXT[path.extname(lower)] ?? null
}

export function isOwnFile(file: string): boolean {
  return OWN_FILES.has(path.basename(file).toLowerCase())
}

/**
 * The files git would show under root: tracked plus untracked, minus .gitignore'd.
 * Null when root isn't inside a git work tree or git isn't installed.
 */
function gitFiles(root: string): string[] | null {
  const r = spawnSync('git', ['ls-files', '--cached', '--others', '--exclude-standard', '-z'], {
    cwd: root, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, windowsHide: true,
  })
  if (r.error || r.status !== 0) return null
  return r.stdout.split('\0').filter(Boolean).map(p => path.join(root, p))
}

/**
 * Every file under root that quantumsafe reads, as absolute paths. Inside a git repository
 * it follows .gitignore (unless `useGitignore` is false); elsewhere it walks the folders.
 */
export function listFiles(root: string, ignoreDirs: string[] = [], useGitignore = true, exclude?: ExcludeMatcher): string[] {
  const skip = new Set([...DEFAULT_IGNORE_DIRS, ...ignoreDirs])
  const excluded = (full: string) => exclude ? exclude(full, path.relative(root, full)) : false
  const stat = fs.statSync(root)
  if (stat.isFile()) return fileKind(root) && !exclude?.(root, path.basename(root)) ? [root] : []

  if (useGitignore) {
    const listed = gitFiles(root)
    if (listed) {
      return listed
        .filter(f => fileKind(f) && !path.relative(root, f).split(path.sep).slice(0, -1).some(d => skip.has(d)) && !excluded(f))
        .filter(f => { try { return fs.statSync(f).isFile() } catch { return false } })
        .sort()
    }
  }

  const out: string[] = []
  const walk = (dir: string): void => {
    let entries: fs.Dirent[]
    try { entries = fs.readdirSync(dir, { withFileTypes: true }) } catch { return }
    for (const e of entries) {
      const full = path.join(dir, e.name)
      if (e.isDirectory()) {
        if (!skip.has(e.name) && !excluded(full)) walk(full)
      } else if (e.isFile() && fileKind(e.name) && !excluded(full)) {
        out.push(full)
      }
    }
  }
  walk(root)
  return out.sort()
}

/**
 * Whether a JSON file is something quantumsafe wrote (--json, --cbom, --sarif or a baseline
 * under any name). Scanning it would report its own findings again.
 */
export function isOwnOutput(text: string): boolean {
  // Cheap checks first: most JSON files are never parsed
  if (!/^\s*\{/.test(text) || !text.includes('quantumsafe')) return false
  try {
    const o = JSON.parse(text.trim())
    if (o.tool?.name === 'quantumsafe' && o.schemaVersion !== undefined && Array.isArray(o.findings) && typeof o.summary === 'object') return true
    if (o.tool === 'quantumsafe' && Array.isArray(o.findings)) return true
    if (o.bomFormat === 'CycloneDX') {
      const tools = o.metadata?.tools
      return [tools?.components ?? tools].flat().some(t => t?.name === 'quantumsafe')
    }
    return Array.isArray(o.runs) && o.runs.some((run: { tool?: { driver?: { name?: string } } }) => run?.tool?.driver?.name === 'quantumsafe')
  } catch {
    return false
  }
}

/** Reads a text file, or null if it is too big or looks binary. */
export function readText(file: string, maxSize: number): string | null {
  try {
    const stat = fs.statSync(file)
    if (stat.size > maxSize) return null
    const buf = fs.readFileSync(file)
    if (buf.subarray(0, 8000).includes(0)) return null
    return buf.toString('utf8')
  } catch {
    return null
  }
}
