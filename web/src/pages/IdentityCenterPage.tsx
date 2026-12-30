import { useSearchParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { PageHeader } from '@/components/PageHeader'
import { Tabs } from '@/components/ui/Tabs'
import { IdentityCenterBindingsCard } from '@/components/authCenter/IdentityCenterBindingsCard'
import { IdentityCenterProvidersCard } from '@/components/authCenter/IdentityCenterProvidersCard'
import { IdentityCenterSettingsCard } from '@/components/authCenter/IdentityCenterSettingsCard'

type Tab = 'providers' | 'bindings' | 'settings'

function parseTab(value: string | null): Tab {
  return value === 'bindings' || value === 'settings' ? value : 'providers'
}

/** Independent identity center administration (Phase 1A). */
export function IdentityCenterPage() {
  const { t } = useTranslation()
  const [searchParams, setSearchParams] = useSearchParams()
  const tab = parseTab(searchParams.get('tab'))

  const setTab = (next: string) => {
    const params = new URLSearchParams(searchParams)
    params.set('tab', next)
    setSearchParams(params, { replace: true })
  }

  return (
    <div className="animate-slide-up">
      <PageHeader
        title={t('pages.identityCenter.title')}
        description={t('pages.identityCenter.description')}
      />
      <Tabs
        variant="pill"
        className="mb-5"
        value={tab}
        onChange={setTab}
        items={[
          { value: 'providers', label: t('pages.identityCenter.tabProviders') },
          { value: 'bindings', label: t('pages.identityCenter.tabBindings') },
          { value: 'settings', label: t('pages.identityCenter.tabSettings') },
        ]}
      />
      {tab === 'providers' && <IdentityCenterProvidersCard />}
      {tab === 'bindings' && <IdentityCenterBindingsCard />}
      {tab === 'settings' && <IdentityCenterSettingsCard />}
    </div>
  )
}

export default IdentityCenterPage
