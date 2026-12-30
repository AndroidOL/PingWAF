import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus, Trash } from '@phosphor-icons/react'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Card, CardBody, CardHeader } from '@/components/ui/Card'
import { ConfirmDialog } from '@/components/ui/ConfirmDialog'
import { Dialog } from '@/components/ui/Dialog'
import { EmptyState } from '@/components/ui/EmptyState'
import { ErrorState } from '@/components/ErrorState'
import { Input } from '@/components/ui/Input'
import { Select } from '@/components/ui/Select'
import { SkeletonRows } from '@/components/ui/Skeleton'
import { Switch } from '@/components/ui/Switch'
import { useToast } from '@/components/ui/Toast'
import { authCenterApi, authCenterKeys } from '@/api/authCenter'
import { useCanWrite } from '@/hooks'
import type { AuthCenterProvider } from '@/api/types'

interface ProviderForm {
  name: string
  kind: string
  enabled: boolean
  issuer: string
  allowPrivateNetwork: boolean
  allowInsecureHttp: boolean
}

const EMPTY_FORM: ProviderForm = {
  name: '',
  kind: 'oidc',
  enabled: true,
  issuer: '',
  allowPrivateNetwork: false,
  allowInsecureHttp: false,
}

function configOf(provider: AuthCenterProvider): {
  issuer: string
  allowPrivateNetwork: boolean
  allowInsecureHttp: boolean
} {
  const config = provider.config as Record<string, unknown>
  return {
    issuer: typeof config.issuer === 'string' ? config.issuer : '',
    allowPrivateNetwork: config.allow_private_network === true,
    allowInsecureHttp: config.allow_insecure_http === true,
  }
}

function formFrom(provider: AuthCenterProvider): ProviderForm {
  const config = configOf(provider)
  return {
    name: provider.name,
    kind: provider.kind,
    enabled: provider.enabled,
    issuer: config.issuer,
    allowPrivateNetwork: config.allowPrivateNetwork,
    allowInsecureHttp: config.allowInsecureHttp,
  }
}

export function IdentityCenterProvidersCard() {
  const { t } = useTranslation()
  const toast = useToast()
  const canWrite = useCanWrite()
  const queryClient = useQueryClient()

  const [creating, setCreating] = useState(false)
  const [editing, setEditing] = useState<AuthCenterProvider | null>(null)
  const [form, setForm] = useState<ProviderForm>(EMPTY_FORM)
  const [confirming, setConfirming] = useState<AuthCenterProvider | null>(null)
  const [testingId, setTestingId] = useState<string | null>(null)

  const list = useQuery({
    queryKey: authCenterKeys.providers,
    queryFn: authCenterApi.providers,
    retry: false,
  })
  const plugins = useQuery({
    queryKey: authCenterKeys.plugins,
    queryFn: authCenterApi.plugins,
    retry: false,
  })
  const pluginOptions = (plugins.data?.plugins ?? []).map((plugin) => ({
    value: plugin.kind,
    label: plugin.display_name,
  }))
  if (!pluginOptions.some((option) => option.value === 'oidc')) {
    pluginOptions.push({ value: 'oidc', label: 'OpenID Connect' })
  }

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: authCenterKeys.all })
  }

  const save = useMutation({
    mutationFn: () => {
      const config = {
        issuer: form.issuer.trim(),
        allow_private_network: form.allowPrivateNetwork,
        allow_insecure_http: form.allowInsecureHttp,
      }
      if (editing) {
        return authCenterApi.updateProvider(editing.id, {
          name: form.name.trim(),
          kind: form.kind,
          enabled: form.enabled,
          config,
        })
      }
      return authCenterApi.createProvider({
        name: form.name.trim(),
        kind: form.kind,
        enabled: form.enabled,
        config,
      })
    },
    onSuccess: () => {
      toast.success(
        editing
          ? t('pages.identityCenter.providerSaved')
          : t('pages.identityCenter.providerCreated'),
      )
      close()
      invalidate()
    },
    onError: (error: unknown) => {
      toast.error(error instanceof Error ? error.message : String(error))
    },
  })

  const remove = useMutation({
    mutationFn: (provider: AuthCenterProvider) =>
      authCenterApi.deleteProvider(provider.id),
    onSuccess: () => {
      toast.success(t('pages.identityCenter.providerDeleted'))
      setConfirming(null)
      invalidate()
    },
    onError: (error: unknown) => {
      toast.error(error instanceof Error ? error.message : String(error))
    },
  })

  const runTest = async (provider: AuthCenterProvider) => {
    setTestingId(provider.id)
    try {
      const result = await authCenterApi.testProvider(provider.id)
      const details = result.details as Record<string, unknown> | undefined
      const issuer =
        typeof details?.issuer === 'string' ? details.issuer : provider.name
      toast.success(t('pages.identityCenter.providerTestOk', { issuer }))
    } catch (error) {
      toast.error(
        t('pages.identityCenter.providerTestFailed'),
        error instanceof Error ? error.message : String(error),
      )
    } finally {
      setTestingId(null)
    }
  }

  const patch = (part: Partial<ProviderForm>) =>
    setForm((current) => ({ ...current, ...part }))

  const close = () => {
    setCreating(false)
    setEditing(null)
  }
  const open = creating || editing !== null
  const openCreate = () => {
    setForm(EMPTY_FORM)
    setEditing(null)
    setCreating(true)
  }
  const openEdit = (provider: AuthCenterProvider) => {
    setForm(formFrom(provider))
    setCreating(false)
    setEditing(provider)
  }

  const blockedReason =
    form.name.trim() === ''
      ? t('pages.identityCenter.providerNameRequired')
      : form.issuer.trim() === ''
        ? t('pages.identityCenter.providerIssuerRequired')
        : undefined

  return (
    <Card>
      <CardHeader
        title={t('pages.identityCenter.providersTitle')}
        description={t('pages.identityCenter.providersHint')}
        action={
          canWrite ? (
            <Button
              size="sm"
              variant="secondary"
              icon={<Plus weight="bold" className="h-4 w-4" />}
              onClick={openCreate}
            >
              {t('pages.identityCenter.providerAdd')}
            </Button>
          ) : undefined
        }
      />
      <CardBody>
        {list.isError ? (
          <ErrorState
            variant="inline"
            error={list.error}
            onRetry={() => void list.refetch()}
            retrying={list.isFetching}
          />
        ) : list.isLoading ? (
          <SkeletonRows rows={3} columns={3} />
        ) : (list.data ?? []).length > 0 ? (
          <ul className="flex flex-col">
            {(list.data ?? []).map((provider) => {
              const config = configOf(provider)
              return (
                <li
                  key={provider.id}
                  className="flex items-center justify-between gap-3 border-b border-border py-3 last:border-b-0"
                >
                  <div className="flex min-w-0 flex-col gap-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="truncate text-sm font-medium text-fg-strong">
                        {provider.name}
                      </span>
                      <Badge tone="info" size="sm">
                        {provider.kind}
                      </Badge>
                      {!provider.enabled && (
                        <Badge tone="neutral" size="sm">
                          {t('pages.identityCenter.providerDisabled')}
                        </Badge>
                      )}
                      <span className="text-xs text-fg-subtle">
                        {t('pages.identityCenter.providerUsage', {
                          console: provider.usage.console,
                          site: provider.usage.site,
                          portal: provider.usage.portal,
                        })}
                      </span>
                    </div>
                    <span className="truncate pw-mono text-xs text-fg-subtle">
                      {config.issuer}
                    </span>
                  </div>
                  {canWrite && (
                    <div className="flex shrink-0 items-center gap-1">
                      <Button
                        size="sm"
                        variant="ghost"
                        loading={testingId === provider.id}
                        onClick={() => void runTest(provider)}
                      >
                        {t('pages.identityCenter.providerTest')}
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => openEdit(provider)}
                      >
                        {t('common.edit')}
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        icon={<Trash weight="duotone" className="h-4 w-4" />}
                        aria-label={t('common.delete')}
                        onClick={() => setConfirming(provider)}
                      />
                    </div>
                  )}
                </li>
              )
            })}
          </ul>
        ) : (
          <EmptyState
            title={t('pages.identityCenter.providerEmpty')}
            description={t('pages.identityCenter.providerEmptyHint')}
          />
        )}
      </CardBody>

      <Dialog
        open={open}
        onClose={close}
        title={
          editing
            ? t('pages.identityCenter.providerEdit')
            : t('pages.identityCenter.providerAdd')
        }
        footer={
          <>
            <Button variant="ghost" onClick={close}>
              {t('common.cancel')}
            </Button>
            <Button
              loading={save.isPending}
              disabled={Boolean(blockedReason)}
              title={blockedReason}
              onClick={() => save.mutate()}
            >
              {editing ? t('common.save') : t('common.create')}
            </Button>
          </>
        }
      >
        <div className="flex flex-col gap-4">
          <Input
            label={t('pages.identityCenter.providerName')}
            hint={t('pages.identityCenter.providerNameHint')}
            value={form.name}
            maxLength={128}
            required
            autoFocus
            onChange={(event) => patch({ name: event.target.value })}
          />
          <Select
            label={t('pages.identityCenter.providerKind')}
            value={form.kind}
            disabled={editing !== null}
            onChange={(event) => patch({ kind: event.target.value })}
            options={pluginOptions}
          />
          <Switch
            checked={form.enabled}
            onCheckedChange={(enabled) => patch({ enabled })}
            label={t('pages.identityCenter.providerEnabled')}
            description={t('pages.identityCenter.providerEnabledHint')}
          />
          <Input
            label={t('pages.identityCenter.providerIssuer')}
            hint={t('pages.identityCenter.providerIssuerHint')}
            value={form.issuer}
            placeholder="https://keycloak.example.com/realms/main"
            required
            onChange={(event) => patch({ issuer: event.target.value })}
          />
          <Switch
            checked={form.allowPrivateNetwork}
            onCheckedChange={(checked) =>
              patch({
                allowPrivateNetwork: checked,
                allowInsecureHttp: checked
                  ? form.allowInsecureHttp
                  : false,
              })
            }
            label={t('pages.identityCenter.providerAllowPrivate')}
            description={t('pages.identityCenter.providerAllowPrivateHint')}
          />
          <Switch
            checked={form.allowInsecureHttp}
            disabled={!form.allowPrivateNetwork}
            onCheckedChange={(checked) => patch({ allowInsecureHttp: checked })}
            label={t('pages.identityCenter.providerAllowInsecureHttp')}
            description={t('pages.identityCenter.providerAllowInsecureHttpHint')}
          />
        </div>
      </Dialog>

      <ConfirmDialog
        open={confirming !== null}
        title={t('pages.identityCenter.providerDeleteTitle')}
        description={t('pages.identityCenter.providerDeleteMessage', {
          name: confirming?.name ?? '',
        })}
        confirmLabel={t('common.delete')}
        tone="danger"
        loading={remove.isPending}
        onClose={() => setConfirming(null)}
        onConfirm={() => confirming && remove.mutate(confirming)}
      />
    </Card>
  )
}
