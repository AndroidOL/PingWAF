import { readFileSync } from 'node:fs'
import { test, expect, type APIRequestContext, type Browser, type Page } from '@playwright/test'

type BindingKind = 'oidc' | 'oauth2' | 'ldap-starttls' | 'ldap-ldaps'

type BindingFixture = {
  kind: BindingKind
  label: string
  providerName: string
  bindingId: string
  userId: string
  userEmail: string
}

type Fixtures = {
  bindings: BindingFixture[]
  unlinkedUserEmail: string
}

function requiredEnv(name: string): string {
  const value = process.env[name]?.trim()
  if (!value) throw new Error(`${name} must be set explicitly`)
  return value
}

const baseURL = process.env.E2E_CONSOLE_BASE_URL ?? 'https://127.0.0.1:9080'
const fixtures: Fixtures = JSON.parse(
  readFileSync(requiredEnv('E2E_A5_FIXTURES'), 'utf8'),
)

function bindingOf(kind: BindingKind): BindingFixture {
  const found = fixtures.bindings.find((item) => item.kind === kind)
  if (!found) throw new Error(`missing A5 binding fixture for ${kind}`)
  return found
}

async function adminToken(request: APIRequestContext): Promise<string> {
  const response = await request.post('/api/v1/auth/login', {
    data: {
      email: requiredEnv('E2E_ADMIN_EMAIL'),
      password: requiredEnv('E2E_ADMIN_PASSWORD'),
    },
  })
  expect(response.ok()).toBeTruthy()
  const body = (await response.json()) as { access_token: string }
  return body.access_token
}

async function completeDexLogin(
  page: Page,
  username: string,
  password: string,
) {
  const login = page.locator('input[name="login"]')
  await expect(login).toBeVisible({ timeout: 30_000 })
  await login.fill(username)
  await page.locator('input[name="password"]').fill(password)
  await page.locator('button[type="submit"]').click()
}

async function completeLdapLogin(
  page: Page,
  username: string,
  password: string,
) {
  await expect(page).toHaveURL(/\/auth-center\/login/, { timeout: 30_000 })
  await expect(page.locator('body')).toContainText(
    'PingWAF Console (127.0.0.1)',
  )
  await page.locator('input[name="username"]').fill(username)
  await page.locator('input[name="password"]').fill(password)
  await page.locator('button[type="submit"]').click()
}

async function startLink(
  request: APIRequestContext,
  token: string,
  binding: BindingFixture,
) {
  const response = await request.post(
    `/api/v1/console-auth/users/${binding.userId}/link/${binding.bindingId}`,
    { headers: { Authorization: `Bearer ${token}` } },
  )
  expect(response.ok()).toBeTruthy()
  const body = (await response.json()) as { url: string }
  const cookies = (await response.headersArray())
    .filter((header) => header.name.toLowerCase() === 'set-cookie')
    .map((header) => header.value)
  const parsed = cookies
    .filter(
      (value) =>
        value.startsWith('__Host-pingwaf_console_ac_state_') ||
        value.startsWith('pingwaf_console_ac_state_'),
    )
    .map((value) => {
      const pair = value.split(';')[0]
      const separator = pair.indexOf('=')
      return {
        name: pair.slice(0, separator),
        value: pair.slice(separator + 1),
      }
    })
    .filter((cookie) => cookie.value.length > 0)
  const cookie = parsed[parsed.length - 1]
  if (!cookie) throw new Error('link start did not set a Console state cookie')
  return {
    url: body.url,
    cookieName: cookie.name,
    cookieValue: cookie.value,
  }
}

function waitForConsoleCallback(page: Page, bindingId: string) {
  return page.waitForResponse(
    (response) =>
      response.request().method() === 'GET' &&
      response
        .url()
        .includes(`/api/v1/auth/oidc/${bindingId}/callback`),
    { timeout: 45_000 },
  )
}

async function completeLinkFlow(
  browser: Browser,
  binding: BindingFixture,
  link: { url: string; cookieName: string; cookieValue: string },
) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true })
  await context.addCookies([
    {
      name: link.cookieName,
      value: link.cookieValue,
      url: baseURL,
      secure: true,
      httpOnly: true,
      sameSite: 'Lax',
    },
  ])
  const page = await context.newPage()
  const callback = waitForConsoleCallback(page, binding.bindingId)
  await page.goto(link.url)
  if (binding.kind === 'oidc' || binding.kind === 'oauth2') {
    await completeDexLogin(
      page,
      requiredEnv('E2E_DEX_USER'),
      requiredEnv('E2E_DEX_PASSWORD'),
    )
  } else {
    await completeLdapLogin(
      page,
      requiredEnv('E2E_LDAP_USER'),
      requiredEnv('E2E_LDAP_PASSWORD'),
    )
  }
  const response = await callback
  expect([302, 303]).toContain(response.status())
  expect(response.headers()['location'] ?? '').toContain(
    '/admin-auth?tab=users&linked=1',
  )
  await context.close()
}

test.describe.configure({ mode: 'serial' })

test('explicit administrator link flow links each Auth Center identity', async ({
  browser,
  request,
}) => {
  const token = await adminToken(request)
  for (const binding of fixtures.bindings) {
    const link = await startLink(request, token, binding)
    await completeLinkFlow(browser, binding, link)
    const list = await request.get(
      `/api/v1/console-auth/users/${binding.userId}/auth-center-identities`,
      { headers: { Authorization: `Bearer ${token}` } },
    )
    expect(list.ok()).toBeTruthy()
    const identities = (await list.json()) as Array<{
      binding_id: string
      issuer: string
    }>
    expect(identities).toHaveLength(1)
    expect(identities[0].binding_id).toBe(binding.bindingId)
    expect(identities[0].issuer).toBe(
      `${process.env.E2E_AUTH_CENTER_ORIGIN ?? 'https://sso.ecc-cn.com'}/auth-center`,
    )
  }
})

test('login page shows the Auth Center source badge for console bindings', async ({
  page,
}) => {
  await page.goto('/login')
  for (const binding of fixtures.bindings) {
    const button = page.getByRole('button', {
      name: new RegExp(binding.providerName),
    })
    await expect(button).toBeVisible()
    await expect(button).toContainText('Auth Center')
  }
})

test('OIDC login through Auth Center completes, honors server redirect_after, and logout clears the session', async ({
  browser,
}) => {
  const binding = bindingOf('oidc')
  const context = await browser.newContext({ ignoreHTTPSErrors: true })
  const page = await context.newPage()
  const callback = waitForConsoleCallback(page, binding.bindingId)
  await page.goto('/login?next=/sites')
  await page
    .getByRole('button', { name: new RegExp(binding.providerName) })
    .click()
  await completeDexLogin(
    page,
    requiredEnv('E2E_DEX_USER'),
    requiredEnv('E2E_DEX_PASSWORD'),
  )
  const response = await callback
  expect([302, 303]).toContain(response.status())
  const location = response.headers()['location'] ?? ''
  expect(location).toMatch(/^\/login\/oidc\/callback\?code=/)
  expect(location).not.toContain('next=')
  await expect(page).toHaveURL(/\/sites$/, { timeout: 30_000 })
  expect(
    await page.evaluate(() => localStorage.getItem('pingwaf.token')),
  ).toBeTruthy()
  const storedUser = await page.evaluate(() =>
    JSON.parse(localStorage.getItem('pingwaf.user') ?? '{}'),
  )
  expect(storedUser.email).toBe(binding.userEmail)

  await page.getByRole('button', { name: 'Account settings' }).click()
  await page.getByRole('button', { name: 'Sign out' }).click()
  await expect(page).toHaveURL(/\/login$/)
  expect(
    await page.evaluate(() => localStorage.getItem('pingwaf.token')),
  ).toBeNull()
  await context.close()
})

test('OAuth2 login through Auth Center completes through the OIDC facade', async ({
  browser,
}) => {
  const binding = bindingOf('oauth2')
  const context = await browser.newContext({ ignoreHTTPSErrors: true })
  const page = await context.newPage()
  const callback = waitForConsoleCallback(page, binding.bindingId)
  await page.goto('/login')
  await page
    .getByRole('button', { name: new RegExp(binding.providerName) })
    .click()
  await completeDexLogin(
    page,
    requiredEnv('E2E_DEX_USER'),
    requiredEnv('E2E_DEX_PASSWORD'),
  )
  const response = await callback
  expect([302, 303]).toContain(response.status())
  expect(response.headers()['location'] ?? '').toMatch(
    /^\/login\/oidc\/callback\?code=/,
  )
  await expect(page).toHaveURL(/\/dashboard$/, { timeout: 30_000 })
  const storedUser = await page.evaluate(() =>
    JSON.parse(localStorage.getItem('pingwaf.user') ?? '{}'),
  )
  expect(storedUser.email).toBe(binding.userEmail)
  await context.close()
})

test('LDAP StartTLS and LDAPS login pages show consumer context, reject bad passwords, and never expose credentials', async ({
  browser,
}) => {
  const ldapBindings = fixtures.bindings.filter(
    (item) => item.kind === 'ldap-starttls' || item.kind === 'ldap-ldaps',
  )
  test.skip(ldapBindings.length === 0, 'no LDAP bindings configured')
  for (const binding of ldapBindings) {
    const context = await browser.newContext({ ignoreHTTPSErrors: true })
    const page = await context.newPage()
    await page.goto('/login')
    await page
      .getByRole('button', { name: new RegExp(binding.providerName) })
      .click()
    await expect(page).toHaveURL(/\/auth-center\/login/, { timeout: 30_000 })
    await expect(page.locator('body')).toContainText(
      'PingWAF Console (127.0.0.1)',
    )
    await expect(page.locator('body')).toContainText(binding.providerName)
    await page.locator('input[name="username"]').fill(
      requiredEnv('E2E_LDAP_USER'),
    )
    await page.locator('input[name="password"]').fill('wrong-password')
    await page.locator('button[type="submit"]').click()
    await expect(page.getByText('Invalid username or password')).toBeVisible()
    expect(page.url()).not.toContain('wrong-password')
    expect(await page.content()).not.toContain('wrong-password')

    const callback = waitForConsoleCallback(page, binding.bindingId)
    await page.locator('input[name="username"]').fill(
      requiredEnv('E2E_LDAP_USER'),
    )
    await page.locator('input[name="password"]').fill(
      requiredEnv('E2E_LDAP_PASSWORD'),
    )
    await page.locator('button[type="submit"]').click()
    const response = await callback
    expect([302, 303]).toContain(response.status())
    const location = response.headers()['location'] ?? ''
    expect(location).toMatch(/^\/login\/oidc\/callback\?code=/)
    expect(location).not.toContain('next=')
    await expect(page).toHaveURL(/\/dashboard$/, { timeout: 30_000 })
    const storedUser = await page.evaluate(() =>
      JSON.parse(localStorage.getItem('pingwaf.user') ?? '{}'),
    )
    expect(storedUser.email).toBe(binding.userEmail)
    const storage = await page.evaluate(() =>
      JSON.stringify({
        local: { ...localStorage },
        session: { ...sessionStorage },
        cookie: document.cookie,
      }),
    )
    expect(storage).not.toContain(requiredEnv('E2E_LDAP_PASSWORD'))
    await context.close()
  }
})

test('unlinked upstream identity is denied without auto-provisioning', async ({
  browser,
  request,
}) => {
  const binding = bindingOf('oidc')
  const context = await browser.newContext({ ignoreHTTPSErrors: true })
  const page = await context.newPage()
  const callback = waitForConsoleCallback(page, binding.bindingId)
  await page.goto('/login')
  await page
    .getByRole('button', { name: new RegExp(binding.providerName) })
    .click()
  await completeDexLogin(
    page,
    requiredEnv('E2E_DEX_UNLINKED_USER'),
    requiredEnv('E2E_DEX_UNLINKED_PASSWORD'),
  )
  const response = await callback
  expect([302, 303]).toContain(response.status())
  expect(response.headers()['location'] ?? '').toContain(
    '/login?error=oidc_failed&reason=not_linked',
  )
  await expect(page).toHaveURL(/\/login\?error=oidc_failed&reason=not_linked/)
  expect(
    await page.evaluate(() => localStorage.getItem('pingwaf.token')),
  ).toBeNull()

  const token = await adminToken(request)
  const users = await request.get('/api/v1/users?page_size=100', {
    headers: { Authorization: `Bearer ${token}` },
  })
  expect(users.ok()).toBeTruthy()
  const body = (await users.json()) as { items: Array<{ email: string }> }
  expect(
    body.items.some((item) => item.email === fixtures.unlinkedUserEmail),
  ).toBe(false)
  await context.close()
})

test('callback page without a code fails closed and offers a way back to login', async ({
  page,
}) => {
  await page.goto('/login/oidc/callback')
  await expect(
    page.getByRole('heading', { name: 'Sign-in failed' }),
  ).toBeVisible()
  await expect(
    page.getByText(/callback did not include an authorization code/i),
  ).toBeVisible()
  await page.getByRole('button', { name: 'Back to sign-in' }).click()
  await expect(page).toHaveURL(/\/login$/)
})
