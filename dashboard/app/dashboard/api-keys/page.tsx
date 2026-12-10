"use client"

import { useEffect, useRef, useState, type FormEvent } from "react"
import { flushSync } from "react-dom"
import { Copy } from "lucide-react"
import { Content, EmptyLine, LoadingLine, PageHeader } from "@/components/page-header"
import { Tag } from "@/components/status"
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription,
  AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api } from "@/lib/api"
import { formatDateTime } from "@/lib/format"
import { toast } from "@/lib/toast"
import type { ApiKeyMetadata } from "@/lib/types"

type KeyDialog = { kind: "create" } | { kind: "reveal"; secret: string } | { kind: "revoke"; key: ApiKeyMetadata }

export default function ApiKeysPage() {
  const [keys, setKeys] = useState<ApiKeyMetadata[] | null>(null)
  const [loadFailed, setLoadFailed] = useState(false)
  const [revision, setRevision] = useState(0)
  const [dialog, setDialog] = useState<KeyDialog | null>(null)
  const [name, setName] = useState("")
  const [busy, setBusy] = useState(false)
  const pending = useRef(false)
  const trimmedName = name.trim()
  const validName = trimmedName.length > 0 && Array.from(trimmedName).length <= 100

  useEffect(() => {
    let active = true
    api.getApiKeys().then(({ keys }) => {
      if (active) setKeys(keys)
    }).catch(() => {
      if (active) setLoadFailed(true)
    })
    return () => { active = false }
  }, [revision])

  useEffect(() => {
    // Remove the secret before the browser caches the page for back navigation.
    const closeOnPageHide = () => flushSync(() => setDialog(null))
    window.addEventListener("pagehide", closeOnPageHide)
    return () => window.removeEventListener("pagehide", closeOnPageHide)
  }, [])

  function closeDialog() {
    if (!pending.current) setDialog(null)
  }

  async function createKey(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (pending.current || !validName || dialog?.kind !== "create") return
    pending.current = true
    setBusy(true)
    try {
      const { key, secret } = await api.createApiKey(trimmedName)
      setKeys(current => [key, ...(current ?? [])])
      setDialog(current => current === dialog ? { kind: "reveal", secret } : current)
    } catch {
      toast.error("Could not create the API key.")
    } finally {
      pending.current = false
      setBusy(false)
    }
  }

  async function revokeKey() {
    if (pending.current || dialog?.kind !== "revoke") return
    pending.current = true
    setBusy(true)
    try {
      await api.revokeApiKey(dialog.key.id)
      setKeys(null)
      setRevision(value => value + 1)
      setDialog(null)
    } catch {
      toast.error("Could not revoke the API key.")
    } finally {
      pending.current = false
      setBusy(false)
    }
  }

  async function copyKey() {
    if (dialog?.kind !== "reveal") return
    try {
      await navigator.clipboard.writeText(dialog.secret)
      toast.success("API key copied.")
    } catch {
      toast.error("Select the API key and copy it manually.")
    }
  }

  return (
    <>
      <PageHeader title="API Keys" description="Your organization owns these keys. Clients can use them only for fetch requests.">
        <Button disabled={keys === null} onClick={() => { setName(""); setDialog({ kind: "create" }) }}>Create key</Button>
      </PageHeader>
      <Content>
        {loadFailed ? (
          <EmptyLine>Could not load API keys. Reload the page to try again.</EmptyLine>
        ) : keys === null ? (
          <LoadingLine />
        ) : keys.length === 0 ? (
          <EmptyLine>No API keys yet.</EmptyLine>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Created</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Revoked</TableHead>
                <TableHead><span className="sr-only">Actions</span></TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {keys.map(key => (
                <TableRow key={key.id}>
                  <TableCell className="font-mono font-medium">{key.name}</TableCell>
                  <TableCell className="num">{formatDateTime(key.created_at)}</TableCell>
                  <TableCell><Tag strong={key.revoked_at === null}>{key.revoked_at === null ? "Active" : "Revoked"}</Tag></TableCell>
                  <TableCell className="num">{formatDateTime(key.revoked_at)}</TableCell>
                  <TableCell className="text-right">
                    {key.revoked_at === null && (
                      <Button variant="outline" size="sm" onClick={() => setDialog({ kind: "revoke", key })}>Revoke key</Button>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </Content>
      <Dialog open={dialog?.kind === "create" || dialog?.kind === "reveal"} onOpenChange={open => !open && closeDialog()}>
        {dialog?.kind === "create" && (
          <DialogContent>
            <form onSubmit={createKey} className="space-y-4">
              <DialogHeader>
                <DialogTitle>Create key</DialogTitle>
                <DialogDescription>Enter a name with up to 100 characters.</DialogDescription>
              </DialogHeader>
              <div className="space-y-1.5">
                <Label htmlFor="key-name">Name</Label>
                <Input id="key-name" required autoFocus disabled={busy} value={name} onChange={event => setName(event.target.value)} />
              </div>
              <DialogFooter>
                <Button type="button" variant="outline" disabled={busy} onClick={closeDialog}>Cancel</Button>
                <Button type="submit" disabled={busy || !validName}>Create key</Button>
              </DialogFooter>
            </form>
          </DialogContent>
        )}
        {dialog?.kind === "reveal" && (
          <DialogContent>
            <DialogHeader>
              <DialogTitle>API key created</DialogTitle>
              <DialogDescription>Copy this key now. You cannot see it again after you close this dialog.</DialogDescription>
            </DialogHeader>
            <div className="space-y-1.5">
              <Label htmlFor="key-secret">API key</Label>
              <div className="flex items-center gap-2">
                <Input id="key-secret" className="font-mono select-all" readOnly autoComplete="off" value={dialog.secret} />
                <Button variant="outline" onClick={copyKey}><Copy aria-hidden />Copy</Button>
              </div>
            </div>
            <p className="text-muted-foreground">
              Send this header with each fetch request: <code>Z-Authorization: Bearer &lt;key&gt;</code>
            </p>
            <DialogFooter><Button onClick={closeDialog}>Done</Button></DialogFooter>
          </DialogContent>
        )}
      </Dialog>
      <AlertDialog open={dialog?.kind === "revoke"} onOpenChange={open => !open && closeDialog()}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Revoke key “{dialog?.kind === "revoke" && dialog.key.name}”?</AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div className="space-y-2">
                <p>Public key ID: <code>{dialog?.kind === "revoke" && dialog.key.id}</code></p>
                <p>
                  Before you revoke this key, match the public key ID above to <code>&lt;id&gt;</code> in your API key: <code>rota_fetch_&lt;id&gt;.&lt;secret&gt;</code>.
                  Fetch requests require the full key in <code>Z-Authorization: Bearer &lt;key&gt;</code>.
                </p>
                <p>After you revoke this key, Rota rejects new fetch requests that use it.</p>
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busy}>Cancel</AlertDialogCancel>
            <AlertDialogAction disabled={busy} onClick={event => { event.preventDefault(); void revokeKey() }}>Revoke key</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}
