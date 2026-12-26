// quantumsafe.json: project settings, found by walking up from the scanned folder to the
// repository root.
//
//   {
//     "exclude": ["vendor", "**/testdata", "*_test.go"],
//     "rules": { "aes-128": "off", "jwt-alg": "low" },
//     "failOn": "medium",
//     "includeSafe": true,
//     "baseline": "quantumsafe-baseline.json"
//   }
//
// Paths in it (anchored exclude patterns, baseline) are relative to the file's folder.

import fs from 'node:fs'
import path from 'node:path'
import { RULE_IDS } from './rules'
import type { Priority, RuleSetting, ScanOptions } from './types'

export const CONFIG_FILE = 'quantumsafe.json'

export interface Config {
  exclude?: string[]
  rules?: Record<string, RuleSetting>
  failOn?: Priority | 'never'
  includeSafe?: boolean
  baseline?: string
}

export interface LoadedConfig {
  /** Absolute path of the config file */
  file: string
  /** Its folder: what relative paths in it start from */
  dir: string
  config: Config
}

export class ConfigError extends Error {}

const FAIL_ON = ['high', 'medium', 'low', 'never']
const RULE_SETTINGS = ['off', 'high', 'medium', 'low']
const KEYS = ['$schema', 'exclude', 'rules', 'failOn', 'includeSafe', 'baseline']

/**
 * The nearest quantumsafe.json at or above `start` (a folder or a file), stopping at the
 * repository root (the first folder with a .git) or the filesystem root. Null if there is none.
 */
export function findConfig(start: string): string | null {
  let dir = path.resolve(start)
  try { if (fs.statSync(dir).isFile()) dir = path.dirname(dir) } catch { /* may not exist yet */ }
  for (;;) {
    const candidate = path.join(dir, CONFIG_FILE)
    if (fs.existsSync(candidate)) return candidate
    if (fs.existsSync(path.join(dir, '.git'))) return null
    const parent = path.dirname(dir)
    if (parent === dir) return null
    dir = parent
  }
}

/** Reads and checks a config file. Throws ConfigError with a message meant for the user. */
export function loadConfig(file: string): LoadedConfig {
  const abs = path.resolve(file)
  let raw: unknown
  try {
    raw = JSON.parse(fs.readFileSync(abs, 'utf8'))
  } catch (e) {
    const why = (e as NodeJS.ErrnoException).code === 'ENOENT' ? 'file not found' : (e as Error).message
    throw new ConfigError(`${file}: ${why}`)
  }
  return { file: abs, dir: path.dirname(abs), config: validateConfig(raw, file) }
}

export function validateConfig(raw: unknown, label = CONFIG_FILE): Config {
  const bad = (msg: string): never => { throw new ConfigError(`${label}: ${msg}`) }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) bad('must be a JSON object')
  const o = raw as Record<string, unknown>
  for (const k of Object.keys(o)) if (!KEYS.includes(k)) bad(`unknown key "${k}" (known: ${KEYS.slice(1).join(', ')})`)

  const config: Config = {}
  if (o.exclude !== undefined) {
    if (!Array.isArray(o.exclude) || o.exclude.some(x => typeof x !== 'string')) bad('"exclude" must be a list of patterns')
    config.exclude = o.exclude as string[]
  }
  if (o.rules !== undefined) {
    if (!o.rules || typeof o.rules !== 'object' || Array.isArray(o.rules)) bad('"rules" must be an object of rule id → setting')
    const rules: Record<string, RuleSetting> = {}
    for (const [id, v] of Object.entries(o.rules as Record<string, unknown>)) {
      if (!RULE_IDS.includes(id)) bad(`unknown rule "${id}" in "rules". Rule ids are listed in the README, and every finding shows its rule in --json`)
      if (typeof v !== 'string' || !RULE_SETTINGS.includes(v)) bad(`rule "${id}" must be one of ${RULE_SETTINGS.join(', ')}, not ${JSON.stringify(v)}`)
      rules[id] = v as RuleSetting
    }
    config.rules = rules
  }
  if (o.failOn !== undefined) {
    if (typeof o.failOn !== 'string' || !FAIL_ON.includes(o.failOn)) bad(`"failOn" must be one of ${FAIL_ON.join(', ')}`)
    config.failOn = o.failOn as Priority | 'never'
  }
  if (o.includeSafe !== undefined) {
    if (typeof o.includeSafe !== 'boolean') bad('"includeSafe" must be true or false')
    config.includeSafe = o.includeSafe as boolean
  }
  if (o.baseline !== undefined) {
    if (typeof o.baseline !== 'string' || !o.baseline) bad('"baseline" must be a file path')
    config.baseline = o.baseline as string
  }
  return config
}

/** The scan options a config gives: exclude (anchored at the config's folder) and rules. */
export function scanOptionsFrom(loaded: LoadedConfig | null): ScanOptions {
  if (!loaded) return {}
  const { config, dir, file } = loaded
  return {
    exclude: config.exclude,
    excludeBase: dir,
    rules: config.rules,
    includeSafe: config.includeSafe,
    skipFiles: [file, ...(config.baseline ? [path.resolve(dir, config.baseline)] : [])],
  }
}
