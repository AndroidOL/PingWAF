import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { OIDC_SECRET_MASK } from '@/api/types'
import { authCenterKeys } from '@/api/authCenter'

const read = (path: string) => readFileSync(resolve(process.cwd(), path), 'utf8')

describe('identity center API contract', () => {
  const src = read('src/api/authCenter.ts')

  it('uses the auth-center REST paths for settings, plugins, providers and bindings', () => {
    for (const path of [
      "'/auth-center/settings'",
      "'/auth-center/plugins'",
      "'/auth-center/providers'",
      '`/auth-center/providers/${id}`',
      '`/auth-center/providers/${id}/test`',
      "'/auth-center/bindings'",
      '`/auth-center/bindings/${id}`',
      '`/auth-center/bindings/${id}/test`',
      '`/auth-center/consumers/site/${siteId}/bindings`',
      "'/auth-center/consumers/console/bindings'",
      "'/auth-center/consumers/portal/bindings'",
    ]) {
      expect(src).toContain(path)
    }
  })

  it('exposes stable query keys for cache invalidation', () => {
    expect(authCenterKeys.all).toEqual(['auth-center'])
    expect(authCenterKeys.settings).toEqual(['auth-center', 'settings'])
    expect(authCenterKeys.plugins).toEqual(['auth-center', 'plugins'])
    expect(authCenterKeys.providers).toEqual(['auth-center', 'providers'])
    expect(authCenterKeys.bindings).toEqual(['auth-center', 'bindings'])
  })
})

describe('identity center frontend wiring', () => {
  it('registers an admin-only route, sidebar entry and command palette entry', () => {
    const router = read('src/router/index.tsx')
    expect(router).toContain("path: 'identity-center'")
    expect(router).toContain('<IdentityCenterPage />')
    expect(router).toContain('RequireAdmin')

    const sidebar = read('src/components/ui/Sidebar.tsx')
    expect(sidebar).toContain("'/identity-center'")
    expect(sidebar).toContain("to: '/identity-center'")

    const palette = read('src/components/CommandPalette.tsx')
    expect(palette).toContain("'/identity-center'")
    expect(palette).toContain("to: '/identity-center'")

    expect(read('src/layouts/AppLayout.tsx')).toContain(
      "'identity-center': 'pages.identityCenter.title'",
    )
    expect(read('src/hooks/useAssistantChat.ts')).toContain('identity-center')
  })

  it('wires provider and binding management with dynamic plugin fields, masked secrets and test actions', () => {
    const providers = read('src/components/authCenter/IdentityCenterProvidersCard.tsx')
    for (const token of [
      'authCenterApi.plugins',
      'scope === \'provider\'',
      'selectedFields.map',
      'fieldLabel',
      'providerTest',
      'deleteProvider',
      'providerUsage',
      'defaultValue: plugin.display_name',
    ]) {
      expect(providers).toContain(token)
    }
    const bindings = read('src/components/authCenter/IdentityCenterBindingsCard.tsx')
    for (const token of [
      'authCenterApi.plugins',
      'bindingConsumerKind',
      'bindingSite',
      'fieldLabel',
      'field.secret',
      'bindingClearSecret',
      'bindingTest',
      'OIDC_SECRET_MASK',
      'scope === \'binding\'',
    ]) {
      expect(bindings).toContain(token)
    }
    expect(bindings).toContain("t(`pages.identityCenter.consumer_${kind}`)")
    const settings = read('src/components/authCenter/IdentityCenterSettingsCard.tsx')
    expect(settings).toContain('publicUrl')
    expect(settings).toContain('updateSettings')
    expect(settings).toContain('keyConfigured')
  })

  it('keeps the stored secret mask contract constant', () => {
    expect(OIDC_SECRET_MASK).toBe('***')
  })
})

describe('identity center locale contract', () => {
  const sources = [
    'src/pages/IdentityCenterPage.tsx',
    'src/components/authCenter/IdentityCenterProvidersCard.tsx',
    'src/components/authCenter/IdentityCenterBindingsCard.tsx',
    'src/components/authCenter/IdentityCenterSettingsCard.tsx',
  ]
    .map(read)
    .join('\n')

  it('defines every static pages.identityCenter key in en, zh and ja', () => {
    const keys = new Set<string>()
    for (const match of sources.matchAll(
      /t\('(pages\.identityCenter\.[A-Za-z0-9_]+)'/g,
    )) {
      keys.add(match[1]!)
    }
    for (const dynamic of [
      'consumer_console',
      'consumer_portal',
      'consumer_site',
      'plugin_oidc',
      'plugin_oauth2',
      'plugin_ldap',
      'field_issuer',
      'field_allow_private_network',
      'field_allow_insecure_http',
      'field_allow_insecure_ldap',
      'field_client_id',
      'field_client_secret',
      'field_scopes',
      'field_auto_provision',
      'field_extra_claims',
      'field_authorization_endpoint',
      'field_token_endpoint',
      'field_userinfo_endpoint',
      'field_subject_claim',
      'field_email_claim',
      'field_name_claim',
      'field_url',
      'field_base_dn',
      'field_user_filter',
      'field_subject_attribute',
      'field_email_attribute',
      'field_name_attribute',
      'field_group_attribute',
      'field_start_tls',
      'field_bind_dn',
      'field_bind_password',
    ]) {
      keys.add(`pages.identityCenter.${dynamic}`)
    }
    expect(keys.size).toBeGreaterThan(40)
    for (const lang of ['en', 'zh', 'ja']) {
      const parsed = JSON.parse(
        read(`src/i18n/locales/${lang}/common.json`),
      ) as {
        nav: Record<string, string>
        pages: { identityCenter: Record<string, string> }
      }
      expect(parsed.nav.identityCenter, `${lang}.nav.identityCenter`).toBeTruthy()
      for (const key of keys) {
        const name = key.slice('pages.identityCenter.'.length)
        expect(
          parsed.pages.identityCenter[name],
          `${lang}:${key}`,
        ).toBeTruthy()
      }
    }
  })
})
