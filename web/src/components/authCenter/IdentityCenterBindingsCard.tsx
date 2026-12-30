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
import { OIDC_SECRET_MASK } from '@/api/types'
import { useCanWrite, useSitesList } from '@/hooks'
import type {
  AuthCenterBinding,
  AuthCenterConsumerKind,
  AuthCenterPluginField,
} from '@/api/types'

interface BindingForm {
  providerId: string
  consumerKind: AuthCenterConsumerKind
  siteId: string
  enabled: boolean
  config: Record<string, unknown>
  secrets: Record<string, string>
  clearSecrets: Record<string, boolean>
}

const EMPTY_FORM: BindingForm = {
  providerId: '',
  consumerKind: 'console',
  siteId: '',
  enabled: true,
  config: {},
  secrets: {},
  clearSecrets: {},
}

function bindingFields(
  fields: AuthCenterPluginField[] | undefined,
): AuthCenterPluginField[] {
  return (fields ?? []).filter((field) => field.scope === 'binding')
}

function initialConfig(
  fields: AuthCenterPluginField[],
  existing?: Record<string, unknown>,
): Record<string, unknown> {
  const config: Record<string, unknown> = {}
  for (const field of fields) {
    if (field.secret) continue
    const value = existing?.[field.key] ?? field.default
    if (field.input === 'boolean') {
      config[field.key] = value === true
    } else if (field.input === 'scopes' || field.input === 'text_list') {
      config[field.key] = Array.isArray(value)
        ? value.join(' ')
        : typeof value === 'string'
          ? value
          : ''
    } else {
      config[field.key] = typeof value === 'string' ? value : ''
    }
  }
  return config
}

function buildBindingConfig(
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

export function IdentityCenterBindingsCard() {
  const { t } = useTranslation()
  const toast = useToast()
  const canWrite = useCanWrite()
  const queryClient = useQueryClient()
  const sitesQuery = useSitesList()
  const sites = sitesQuery.data ?? []

  const [creating, setCreating] = useState(false)
  const [editing, setEditing] = useState<AuthCenterBinding | null>(null)
  const [form, setForm] = useState<BindingForm>(EMPTY_FORM)
  const [confirming, setConfirming] = useState<AuthCenterBinding | null>(null)
  const [testingId, setTestingId] = useState<string | null>(null)

  const list = useQuery({
    queryKey: authCenterKeys.bindings,
    queryFn: () => authCenterApi.bindings(),
    retry: false,
  })
  const providers = useQuery({
    queryKey: authCenterKeys.providers,
    queryFn: authCenterApi.providers,
    retry: false,
  })
  const plugins = useQuery({
    queryKey: authCenterKeys.plugins,
    queryFn: authCenterApi.plugins,
    retry: false,
  })

  const providerList = providers.data ?? []
  const pluginList = plugins.data?.plugins ?? []
  const providerOptions = providerList.map((provider) => ({
    value: provider.id,
    label: `${provider.name} (${t(`pages.identityCenter.plugin_${provider.kind}`, { defaultValue: provider.kind })})`,
  }))
  const siteOptions = sites.map((site) => ({
    value: site.id,
    label: `${site.name} (${site.domain})`,
  }))
  const siteName = (siteId: string | null) => {
    if (!siteId) return '—'
    const site = sites.find((candidate) => candidate.id === siteId)
    return site ? `${site.name} (${site.domain})` : siteId
  }
  const selectedProvider = providerList.find(
    (provider) => provider.id === form.providerId,
  )
  const selectedKind = editing?.provider_kind ?? selectedProvider?.kind ?? 'oidc'
  const plugin = pluginList.find((candidate) => candidate.kind === selectedKind)
  const fields = bindingFields(plugin?.fields)
  const fieldLabel = (key: string) => t(`pages.identityCenter.field_${key}`)
  const consumerLabel = (kind: AuthCenterConsumerKind) =>
    t(`pages.identityCenter.consumer_${kind}`)

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: authCenterKeys.all })
  }

  const save = useMutation({
    mutationFn: () => {
      const config = buildBindingConfig(fields, form.config)
      const secrets: Record<string, string> = {}
      for (const field of fields) {
        if (!field.secret) continue
        if (editing) {
          if (form.clearSecrets[field.key]) {
            secrets[field.key] = ''
          } else {
            const value = (form.secrets[field.key] ?? '').trim()
            if (value !== '') secrets[field.key] = value
          }
        } else {
          const value = (form.secrets[field.key] ?? '').trim()
          if (value !== '') secrets[field.key] = value
        }
      }
      if (editing) {
        return authCenterApi.updateBinding(editing.id, {
          enabled: form.enabled,
          config,
          secrets,
        })
      }
      return authCenterApi.createBinding({
        provider_id: form.providerId,
        consumer_kind: form.consumerKind,
        consumer_id: form.consumerKind === 'site' ? form.siteId : null,
        enabled: form.enabled,
        config,
        secrets,
      })
    },
    onSuccess: () => {
      toast.success(
        editing
          ? t('pages.identityCenter.bindingSaved')
          : t('pages.identityCenter.bindingCreated'),
      )
      close()
      invalidate()
    },
    onError: (error: unknown) => {
      toast.error(error instanceof Error ? error.message : String(error))
    },
  })

  const remove = useMutation({
    mutationFn: (binding: AuthCenterBinding) =>
      authCenterApi.deleteBinding(binding.id),
    onSuccess: () => {
      toast.success(t('pages.identityCenter.bindingDeleted'))
      setConfirming(null)
      invalidate()
    },
    onError: (error: unknown) => {
      toast.error(error instanceof Error ? error.message : String(error))
    },
  })

  const runTest = async (binding: AuthCenterBinding) => {
    setTestingId(binding.id)
    try {
      const result = await authCenterApi.testBinding(binding.id)
      const details = result.details as Record<string, unknown> | undefined
      const summary =
        typeof details?.issuer === 'string'
          ? details.issuer
          : typeof details?.authorization_endpoint === 'string'
            ? details.authorization_endpoint
            : typeof details?.url === 'string'
              ? details.url
              : binding.provider_name
      toast.success(t('pages.identityCenter.bindingTestOk', { issuer: summary }))
    } catch (error) {
      toast.error(
        t('pages.identityCenter.bindingTestFailed'),
        error instanceof Error ? error.message : String(error),
      )
    } finally {
      setTestingId(null)
    }
  }

  const patch = (part: Partial<BindingForm>) =>
    setForm((current) => ({ ...current, ...part }))

  const patchConfig = (key: string, value: unknown) =>
    setForm((current) => ({
      ...current,
      config: { ...current.config, [key]: value },
    }))

  const patchSecret = (key: string, value: string) =>
    setForm((current) => ({
      ...current,
      secrets: { ...current.secrets, [key]: value },
    }))

  const patchClearSecret = (key: string, value: boolean) =>
    setForm((current) => ({
      ...current,
      clearSecrets: { ...current.clearSecrets, [key]: value },
    }))

  const close = () => {
    setCreating(false)
    setEditing(null)
  }
  const open = creating || editing !== null
  const fieldsForProvider = (providerId: string) => {
    const provider = providerList.find((candidate) => candidate.id === providerId)
    const plugin = pluginList.find(
      (candidate) => candidate.kind === (provider?.kind ?? 'oidc'),
    )
    return bindingFields(plugin?.fields)
  }
  const openCreate = () => {
    const providerId = providerList[0]?.id ?? ''
    const fields = fieldsForProvider(providerId)
    setForm({
      ...EMPTY_FORM,
      providerId,
      config: initialConfig(fields),
    })
    setEditing(null)
    setCreating(true)
  }
  const openEdit = (binding: AuthCenterBinding) => {
    const fields = fieldsForProvider(binding.provider_id)
    setForm({
      providerId: binding.provider_id,
      consumerKind: binding.consumer_kind,
      siteId: binding.consumer_id ?? '',
      enabled: binding.enabled,
      config: initialConfig(fields, binding.config),
      secrets: {},
      clearSecrets: {},
    })
    setCreating(false)
    setEditing(binding)
  }

  const missingField = fields.find((field) => {
    if (!field.required || field.secret || field.input === 'boolean') {
      return false
    }
    const raw = form.config[field.key]
    return typeof raw !== 'string' || raw.trim() === ''
  })
  const blockedReason =
    form.providerId === ''
      ? t('pages.identityCenter.bindingProviderRequired')
      : form.consumerKind === 'site' && form.siteId === ''
        ? t('pages.identityCenter.bindingSiteRequired')
        : missingField
          ? t('pages.identityCenter.bindingRequiredField', {
              field: fieldLabel(missingField.key),
            })
          : undefined

  return (
    <Card>
      <CardHeader
        title={t('pages.identityCenter.bindingsTitle')}
        description={t('pages.identityCenter.bindingsHint')}
        action={
          canWrite ? (
            <Button
              size="sm"
              variant="secondary"
              icon={<Plus weight="bold" className="h-4 w-4" />}
              onClick={openCreate}
            >
              {t('pages.identityCenter.bindingAdd')}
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
            {(list.data ?? []).map((binding) => {
              const config = binding.config as Record<string, unknown>
              const summary =
                typeof config.client_id === 'string'
                  ? config.client_id
                  : typeof config.bind_dn === 'string'
                    ? config.bind_dn
                    : ''
              return (
                <li
                  key={binding.id}
                  className="flex items-center justify-between gap-3 border-b border-border py-3 last:border-b-0"
                >
                  <div className="flex min-w-0 flex-col gap-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="truncate text-sm font-medium text-fg-strong">
                        {binding.provider_name}
                      </span>
                      <Badge tone="info" size="sm">
                        {t(`pages.identityCenter.plugin_${binding.provider_kind}`, {
                          defaultValue: binding.provider_kind,
                        })}
                      </Badge>
                      <Badge tone="neutral" size="sm">
                        {consumerLabel(binding.consumer_kind)}
                      </Badge>
                      {binding.consumer_kind === 'site' && (
                        <span className="truncate text-xs text-fg-subtle">
                          {siteName(binding.consumer_id)}
                        </span>
                      )}
                      {!binding.enabled && (
                        <Badge tone="neutral" size="sm">
                          {t('pages.identityCenter.bindingDisabled')}
                        </Badge>
                      )}
                    </div>
                    <span className="truncate pw-mono text-xs text-fg-subtle">
                      {summary}
                    </span>
                  </div>
                  {canWrite && (
                    <div className="flex shrink-0 items-center gap-1">
                      <Button
                        size="sm"
                        variant="ghost"
                        loading={testingId === binding.id}
                        onClick={() => void runTest(binding)}
                      >
                        {t('pages.identityCenter.bindingTest')}
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => openEdit(binding)}
                      >
                        {t('common.edit')}
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        icon={<Trash weight="duotone" className="h-4 w-4" />}
                        aria-label={t('common.delete')}
                        onClick={() => setConfirming(binding)}
                      />
                    </div>
                  )}
                </li>
              )
            })}
          </ul>
        ) : (
          <EmptyState
            title={t('pages.identityCenter.bindingEmpty')}
            description={t('pages.identityCenter.bindingEmptyHint')}
          />
        )}
      </CardBody>

      <Dialog
        open={open}
        onClose={close}
        title={
          editing
            ? t('pages.identityCenter.bindingEdit')
            : t('pages.identityCenter.bindingAdd')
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
          <Select
            label={t('pages.identityCenter.bindingProvider')}
            hint={t('pages.identityCenter.bindingProviderHint')}
            value={form.providerId}
            disabled={editing !== null}
            onChange={(event) => {
              const providerId = event.target.value
              const nextFields = fieldsForProvider(providerId)
              patch({
                providerId,
                config: initialConfig(nextFields),
                secrets: {},
                clearSecrets: {},
              })
            }}
            options={[
              {
                value: '',
                label: t('pages.identityCenter.bindingProviderPick'),
              },
              ...providerOptions,
            ]}
          />
          <Select
            label={t('pages.identityCenter.bindingConsumerKind')}
            value={form.consumerKind}
            disabled={editing !== null}
            onChange={(event) =>
              patch({
                consumerKind: event.target.value as AuthCenterConsumerKind,
              })
            }
            options={[
              { value: 'console', label: consumerLabel('console') },
              { value: 'portal', label: consumerLabel('portal') },
              { value: 'site', label: consumerLabel('site') },
            ]}
          />
          {form.consumerKind === 'site' && (
            <Select
              label={t('pages.identityCenter.bindingSite')}
              hint={t('pages.identityCenter.bindingSiteHint')}
              value={form.siteId}
              disabled={editing !== null}
              onChange={(event) => patch({ siteId: event.target.value })}
              options={[
                { value: '', label: t('pages.identityCenter.bindingSitePick') },
                ...siteOptions,
              ]}
            />
          )}
          <Switch
            checked={form.enabled}
            onCheckedChange={(enabled) => patch({ enabled })}
            label={t('pages.identityCenter.bindingEnabled')}
            description={t('pages.identityCenter.bindingEnabledHint')}
          />
          {(selectedKind === 'oauth2' || selectedKind === 'ldap') && (
            <p className="text-xs leading-relaxed text-fg-subtle">
              {t('pages.identityCenter.bindingStableSubjectHint')}
            </p>
          )}
          {fields.map((field) => {
            if (field.secret) {
              const stored = editing?.secrets[field.key] === OIDC_SECRET_MASK
              const clearing = form.clearSecrets[field.key] === true
              return (
                <div key={field.key} className="flex flex-col gap-3">
                  <Input
                    label={fieldLabel(field.key)}
                    hint={
                      stored
                        ? t('pages.identityCenter.bindingClientSecretStored')
                        : undefined
                    }
                    type="password"
                    value={form.secrets[field.key] ?? ''}
                    disabled={clearing}
                    placeholder={stored ? OIDC_SECRET_MASK : ''}
                    onChange={(event) =>
                      patchSecret(field.key, event.target.value)
                    }
                  />
                  {stored && (
                    <Switch
                      checked={clearing}
                      onCheckedChange={(checked) =>
                        patchClearSecret(field.key, checked)
                      }
                      label={t('pages.identityCenter.bindingClearSecret')}
                      description={t('pages.identityCenter.bindingClearSecretHint')}
                    />
                  )}
                </div>
              )
            }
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
        title={t('pages.identityCenter.bindingDeleteTitle')}
        description={t('pages.identityCenter.bindingDeleteMessage', {
          name: confirming?.provider_name ?? '',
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
