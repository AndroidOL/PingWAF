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
import type {
  AuthCenterPluginField,
  AuthCenterProvider,
} from '@/api/types'

interface ProviderForm {
  name: string
  kind: string
  enabled: boolean
  config: Record<string, unknown>
}

const EMPTY_FORM: ProviderForm = {
  name: '',
  kind: 'oidc',
  enabled: true,
  config: {},
}

function providerFields(
  fields: AuthCenterPluginField[] | undefined,
): AuthCenterPluginField[] {
  return (fields ?? []).filter((field) => field.scope === 'provider')
}

function defaultConfig(
  fields: AuthCenterPluginField[],
  existing?: Record<string, unknown>,
): Record<string, unknown> {
  const config: Record<string, unknown> = {}
  for (const field of fields) {
    const value = existing?.[field.key] ?? field.default
    if (field.input === 'boolean') {
      config[field.key] = value === true
    } else if (field.input === 'scopes' || field.input === 'text_list') {
      if (Array.isArray(value)) {
        config[field.key] = value.join(' ')
      } else {
        config[field.key] = typeof value === 'string' ? value : ''
      }
    } else {
      config[field.key] = typeof value === 'string' ? value : ''
    }
  }
  return config
}

function buildConfig(
  fields: AuthCenterPluginField[],
  config: Record<string, unknown>,
): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const field of fields) {
    if (field.secret) continue
    const raw = config[field.key]
    if (field.input === 'boolean') {
      out[field.key] = raw === true
      continue
    }
    if (field.input === 'scopes' || field.input === 'text_list') {
      const text = typeof raw === 'string' ? raw : ''
      const list = text
        .split(/[\s,]+/)
        .map((item) => item.trim())
        .filter(Boolean)
      if (list.length > 0 || field.required) {
        out[field.key] = list
      }
      continue
    }
    const text = typeof raw === 'string' ? raw.trim() : ''
    if (text !== '' || field.required) {
      out[field.key] = text
    }
  }
  return out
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
  const pluginList = plugins.data?.plugins ?? []
  const pluginOptions = pluginList.map((plugin) => ({
    value: plugin.kind,
    label: t(`pages.identityCenter.plugin_${plugin.kind}`, {
      defaultValue: plugin.display_name,
    }),
  }))
  if (!pluginOptions.some((option) => option.value === 'oidc')) {
    pluginOptions.push({
      value: 'oidc',
      label: t('pages.identityCenter.plugin_oidc', {
        defaultValue: 'OpenID Connect',
      }),
    })
  }

  const pluginFor = (kind: string) =>
    pluginList.find((plugin) => plugin.kind === kind)
  const selectedFields = providerFields(pluginFor(form.kind)?.fields)
  const fieldLabel = (key: string) => t(`pages.identityCenter.field_${key}`)

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: authCenterKeys.all })
  }

  const save = useMutation({
    mutationFn: () => {
      const config = buildConfig(selectedFields, form.config)
      const payload = {
        name: form.name.trim(),
        kind: form.kind,
        enabled: form.enabled,
        config,
      }
      if (editing) {
        return authCenterApi.updateProvider(editing.id, payload)
      }
      return authCenterApi.createProvider(payload)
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
      const summary =
        typeof details?.issuer === 'string'
          ? details.issuer
          : typeof details?.authorization_endpoint === 'string'
            ? details.authorization_endpoint
            : typeof details?.url === 'string'
              ? details.url
              : provider.name
      toast.success(t('pages.identityCenter.providerTestOk', { issuer: summary }))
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

  const patchConfig = (key: string, value: unknown) =>
    setForm((current) => ({
      ...current,
      config: { ...current.config, [key]: value },
    }))

  const close = () => {
    setCreating(false)
    setEditing(null)
  }
  const open = creating || editing !== null
  const openCreate = () => {
    const kind = pluginList[0]?.kind ?? 'oidc'
    const fields = providerFields(pluginFor(kind)?.fields)
    setForm({
      ...EMPTY_FORM,
      kind,
      config: defaultConfig(fields),
    })
    setEditing(null)
    setCreating(true)
  }
  const openEdit = (provider: AuthCenterProvider) => {
    const fields = providerFields(pluginFor(provider.kind)?.fields)
    setForm({
      name: provider.name,
      kind: provider.kind,
      enabled: provider.enabled,
      config: defaultConfig(fields, provider.config),
    })
    setCreating(false)
    setEditing(provider)
  }

  const missingField = selectedFields.find((field) => {
    if (!field.required || field.input === 'boolean') return false
    const raw = form.config[field.key]
    return typeof raw !== 'string' || raw.trim() === ''
  })
  const blockedReason =
    form.name.trim() === ''
      ? t('pages.identityCenter.providerNameRequired')
      : missingField
        ? t('pages.identityCenter.bindingRequiredField', {
            field: fieldLabel(missingField.key),
          })
        : undefined

  const summaryOf = (provider: AuthCenterProvider) => {
    const fields = providerFields(pluginFor(provider.kind)?.fields)
    for (const field of fields) {
      if (field.input === 'text' && field.key !== 'issuer') {
        const value = provider.config[field.key]
        if (typeof value === 'string' && value !== '') return value
      }
    }
    for (const field of fields) {
      const value = provider.config[field.key]
      if (typeof value === 'string' && value !== '') return value
    }
    return ''
  }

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
            {(list.data ?? []).map((provider) => (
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
                      {t(`pages.identityCenter.plugin_${provider.kind}`, {
                        defaultValue: provider.kind,
                      })}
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
                    {summaryOf(provider)}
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
            ))}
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
            onChange={(event) => {
              const kind = event.target.value
              const fields = providerFields(pluginFor(kind)?.fields)
              patch({ kind, config: defaultConfig(fields) })
            }}
            options={pluginOptions}
          />
          <Switch
            checked={form.enabled}
            onCheckedChange={(enabled) => patch({ enabled })}
            label={t('pages.identityCenter.providerEnabled')}
            description={t('pages.identityCenter.providerEnabledHint')}
          />
          {selectedFields.map((field) => {
            if (field.input === 'boolean') {
              return (
                <Switch
                  key={field.key}
                  checked={form.config[field.key] === true}
                  onCheckedChange={(checked) =>
                    patchConfig(field.key, checked)
                  }
                  label={fieldLabel(field.key)}
                />
              )
            }
            return (
              <Input
                key={field.key}
                label={fieldLabel(field.key)}
                value={
                  typeof form.config[field.key] === 'string'
                    ? (form.config[field.key] as string)
                    : ''
                }
                required={field.required}
                onChange={(event) =>
                  patchConfig(field.key, event.target.value)
                }
              />
            )
          })}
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
