import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Card, CardBody, CardHeader } from '@/components/ui/Card'
import { ErrorState } from '@/components/ErrorState'
import { Input } from '@/components/ui/Input'
import { SkeletonCard } from '@/components/ui/Skeleton'
import { Switch } from '@/components/ui/Switch'
import { useToast } from '@/components/ui/Toast'
import { authCenterApi, authCenterKeys } from '@/api/authCenter'
import { useCanWrite } from '@/hooks'

interface FormState {
  enabled: boolean
  public_url: string
}

const EMPTY_FORM: FormState = { enabled: false, public_url: '' }

/** Independent authentication center singleton settings. */
export function IdentityCenterSettingsCard() {
  const { t } = useTranslation()
  const toast = useToast()
  const canWrite = useCanWrite()
  const queryClient = useQueryClient()
  const [form, setForm] = useState<FormState>(EMPTY_FORM)

  const settingsQuery = useQuery({
    queryKey: authCenterKeys.settings,
    queryFn: authCenterApi.settings,
    retry: false,
  })
  const settings = settingsQuery.data
  const [synced, setSynced] = useState(settings)
  if (settings && settings !== synced) {
    setSynced(settings)
    setForm({ enabled: settings.enabled, public_url: settings.public_url })
  }

  const patch = (part: Partial<FormState>) =>
    setForm((current) => ({ ...current, ...part }))

  const save = useMutation({
    mutationFn: () =>
      authCenterApi.updateSettings({
        enabled: form.enabled,
        public_url: form.public_url.trim(),
      }),
    onSuccess: (updated) => {
      queryClient.setQueryData(authCenterKeys.settings, updated)
      toast.success(t('pages.identityCenter.saved'))
    },
    onError: (error: unknown) => {
      toast.error(
        error instanceof Error
          ? error.message
          : t('pages.identityCenter.saveFailed'),
      )
    },
  })

  if (settingsQuery.isError && !settings) {
    return (
      <Card>
        <CardHeader title={t('pages.identityCenter.settingsTitle')} />
        <CardBody>
          <ErrorState
            variant="inline"
            error={settingsQuery.error}
            onRetry={() => void settingsQuery.refetch()}
            retrying={settingsQuery.isFetching}
          />
        </CardBody>
      </Card>
    )
  }
  if (!settings) return <SkeletonCard />

  const blockedReason =
    form.enabled && form.public_url.trim() === ''
      ? t('pages.identityCenter.publicUrlRequired')
      : undefined

  return (
    <Card>
      <CardHeader
        title={t('pages.identityCenter.settingsTitle')}
        description={t('pages.identityCenter.settingsHint')}
        action={
          <Badge tone={settings.key_configured ? 'success' : 'warning'} dot>
            {settings.key_configured
              ? t('pages.identityCenter.keyConfigured')
              : t('pages.identityCenter.keyMissing')}
          </Badge>
        }
      />
      <CardBody className="flex flex-col gap-4">
        <Switch
          checked={form.enabled}
          disabled={!canWrite}
          onCheckedChange={(enabled) => patch({ enabled })}
          label={t('pages.identityCenter.enabled')}
          description={t('pages.identityCenter.enabledHint')}
        />
        <Input
          label={t('pages.identityCenter.publicUrl')}
          hint={t('pages.identityCenter.publicUrlHint')}
          placeholder="https://auth.pingwaf.local"
          value={form.public_url}
          disabled={!canWrite}
          onChange={(event) => patch({ public_url: event.target.value })}
        />
        {blockedReason && (
          <p className="text-xs text-fg-danger">{blockedReason}</p>
        )}
        {settings.kid && (
          <p className="pw-mono text-xs text-fg-subtle">
            {t('pages.identityCenter.keyId')}: {settings.kid}
          </p>
        )}
        {canWrite && (
          <div className="flex justify-end">
            <Button
              loading={save.isPending}
              disabled={Boolean(blockedReason)}
              onClick={() => save.mutate()}
            >
              {t('pages.identityCenter.saveSettings')}
            </Button>
          </div>
        )}
      </CardBody>
    </Card>
  )
}
