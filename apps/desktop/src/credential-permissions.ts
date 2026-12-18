/** Native startup recovery for the default local credentials document. */

import { dialog } from 'electron'
import { constants } from 'node:fs'
import { open, stat } from 'node:fs/promises'
import type { DesktopMessages } from './locale.ts'

/**
 * Ask before restricting access. Never read the document or repair a replacement file.
 * @param path - Default credentials path in the shared Harness home.
 * @param messages - Shell language available before Host startup.
 * @returns Whether startup may proceed to the Host's own validation.
 */
export async function checkCredentialPermissions(path: string, messages: DesktopMessages): Promise<boolean> {
  if (process.platform === 'win32') return true
  try {
    const original = await stat(path, { bigint: true }).catch((error: NodeJS.ErrnoException) => {
      if (error.code !== 'ENOENT') throw error
      return undefined
    })
    if (!original || (original.mode & 0o077n) === 0n) return true
    if (!original.isFile() || original.nlink !== 1n || Number(original.uid) !== process.geteuid?.()) {
      throw new Error('Cannot repair credentials unless the file is regular, singly linked and owned by this user')
    }
    const { response } = await dialog.showMessageBox({
      type: 'warning', message: messages.credentialPermissions, detail: path,
      buttons: [messages.repairPermissions, messages.exitApplication], defaultId: 1, cancelId: 1, noLink: true,
    })
    if (response !== 0) return false
    const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
    try {
      const current = await file.stat({ bigint: true })
      if (current.dev !== original.dev || current.ino !== original.ino || current.ctimeNs !== original.ctimeNs) {
        throw new Error('Credentials file changed during permission confirmation')
      }
      await file.chmod(0o600)
      const repaired = await stat(path, { bigint: true })
      if (repaired.dev !== current.dev || repaired.ino !== current.ino || (repaired.mode & 0o777n) !== 0o600n) {
        throw new Error('Could not verify credentials permissions')
      }
    } finally {
      await file.close()
    }
    return true
  } catch (error) {
    console.error('Desktop credentials permission check failed', error)
    await dialog.showMessageBox({ type: 'error', message: messages.credentialPermissionsFailed,
      detail: path, buttons: [messages.exitApplication] })
    return false
  }
}
