import path from 'node:path'

/** Whether `target` is `root` itself or somewhere under it. */
export function isInside(root: string, target: string): boolean {
  const rel = path.relative(root, target)
  return rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel)
}
