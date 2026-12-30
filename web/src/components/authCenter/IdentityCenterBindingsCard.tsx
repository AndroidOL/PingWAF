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
} from '@/api/types'

interface BindingForm {
  providerId: string
  consumerKind: AuthCenterConsumerKind
  siteId: string
  enabled: boolean
  clientId: string
  scopes: string
  autoProvision: boolean
  clientSecret: string
  clearSecret: boolean
}

const EMPTY_FORM: BindingForm = {
  providerId: '',
  consumerKind: 'console',
  siteId: '',
  enabled: true,
  clientId: '',
  scopes: 'openid email profile',
  autoProvision: false,
  clientSecret: '',
  clearSecret: false,
}

function formFrom(binding: AuthCenterBinding): BindingForm {
  const config = binding.config as Record<string, unknown>
  const clientId =
    typeof config.client_id === 'string' ? config.client_id : ''
  const scopes = Array.isArray(config.scopes)
    ? config.scopes
        .filter((scope): scope is string => typeof scope === 'string')
        .join(' ')
    : 'openid email profile'
  return {
    providerId: binding.provider_id,
    consumerKind: binding.consumer_kind,
    siteId: binding.consumer_id ?? '',
    enabled: binding.enabled,
    clientId,
    scopes,
    autoProvision: config.auto_provision === true,
    clientSecret: '',
    clearSecret: false,
  }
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

  const providerOptions = (providers.data ?? []).map((provider) => ({
    value: provider.id,
    label: `${provider.name} (${provider.kind})`,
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

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: authCenterKeys.all })
  }

  const save = useMutation({
    mutationFn: () => {
      const config = {
        client_id: form.clientId.trim(),
        scopes: form.scopes
          .split(/[\s,]+/)
          .map((scope) => scope.trim())
          .filter(Boolean),
        auto_provision: form.autoProvision,
      }
      const secrets: Record<string, string> = {}
      if (editing) {
        if (form.clearSecret) {
          secrets.client_secret = ''
        } else if (form.clientSecret.trim() !== '') {
          secrets.client_secret = form.clientSecret.trim()
        }
        return authCenterApi.updateBinding(editing.id, {
          enabled: form.enabled,
          config,
          secrets,
        })
      }
      if (form.clientSecret.trim() !== '') {
        secrets.client_secret = form.clientSecret.trim()
      }
      return authCenterApi.createBinding({
        provider_id: form.providerId,
        consumer_kind: form.consumerKind,
        consumer_id:
          form.consumerKind === 'site' ? form.siteId : null,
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
      const issuer =
        typeof details?.issuer === 'string'
          ? details.issuer
          : binding.provider_name
      toast.success(t('pages.identityCenter.bindingTestOk', { issuer }))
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

  const close = () => {
    setCreating(false)
    setEditing(null)
  }
  const open = creating || editing !== null
  const openCreate = () => {
    setForm({
      ...EMPTY_FORM,
      providerId: (providers.data ?? [])[0]?.id ?? '',
    })
    setEditing(null)
    setCreating(true)
  }
  const openEdit = (binding: AuthCenterBinding) => {
    setForm(formFrom(binding))
    setCreating(false)
    setEditing(binding)
  }

  const storedSecret = editing?.secrets.client_secret === OIDC_SECRET_MASK
  const blockedReason =
    form.providerId === ''
      ? t('pages.identityCenter.bindingProviderRequired')
      : form.clientId.trim() === ''
        ? t('pages.identityCenter.bindingClientIdRequired')
        : form.consumerKind === 'site' && form.siteId === ''
          ? t('pages.identityCenter.bindingSiteRequired')
          : undefined

  const consumerLabel = (kind: AuthCenterConsumerKind) =>
    t(`pages.identityCenter.consumer_${kind}`)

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
              const clientId =
                typeof config.client_id === 'string'
                  ? config.client_id
                  : '—'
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
                        {binding.provider_kind}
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
                      {t('pages.identityCenter.bindingClientId')}: {clientId}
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
            onChange={(event) => patch({ providerId: event.target.value })}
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
          <Input
            label={t('pages.identityCenter.bindingClientId')}
            hint={t('pages.identityCenter.bindingClientIdHint')}
            value={form.clientId}
            required
            onChange={(event) => patch({ clientId: event.target.value })}
          />
          <Input
            label={t('pages.identityCenter.bindingScopes')}
            hint={t('pages.identityCenter.bindingScopesHint')}
            value={form.scopes}
            onChange={(event) => patch({ scopes: event.target.value })}
          />
          <Input
            label={t('pages.identityCenter.bindingClientSecret')}
            hint={
              storedSecret
                ? t('pages.identityCenter.bindingClientSecretStored')
                : t('pages.identityCenter.bindingClientSecretHint')
            }
            type="password"
            value={form.clientSecret}
            disabled={form.clearSecret}
            placeholder={storedSecret ? OIDC_SECRET_MASK : ''}
            onChange={(event) => patch({ clientSecret: event.target.value })}
          />
          {storedSecret && (
            <Switch
              checked={form.clearSecret}
              onCheckedChange={(clearSecret) => patch({ clearSecret })}
              label={t('pages.identityCenter.bindingClearSecret')}
              description={t('pages.identityCenter.bindingClearSecretHint')}
            />
          )}
          {form.consumerKind === 'console' && (
            <Switch
              checked={form.autoProvision}
              onCheckedChange={(autoProvision) => patch({ autoProvision })}
              label={t('pages.identityCenter.bindingAutoProvision')}
              description={t('pages.identityCenter.bindingAutoProvisionHint')}
            />
          )}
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
