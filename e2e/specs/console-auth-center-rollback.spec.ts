import { readFileSync } from 'node:fs'
import { test, expect } from '@playwright/test'

type BindingFixture = {
  kind: string
  label: string
  providerName: string
  bindingId: string
  userId: string
  userEmail: string
}

type Fixtures = {
  bindings: BindingFixture[]
}

function requiredEnv(name: string): string {
  const value = process.env[name]?.trim()
  if (!value) throw new Error(`${name} must be set explicitly`)
  return value
}

const fixtures: Fixtures = JSON.parse(
  readFileSync(requiredEnv('E2E_A5_FIXTURES'), 'utf8'),
)

test('feature flag rollback rejects Auth Center entry and keeps local admin password login', async ({
  page,
  request,
}) => {
  await page.goto('/login')
  for (const binding of fixtures.bindings) {
    await expect(
      page.getByRole('button', {
        name: new RegExp(binding.providerName),
      }),
    ).toHaveCount(0)
  }
  await expect(page.getByText('Auth Center')).toHaveCount(0)
  await expect(page.getByRole('textbox', { name: /Email/ })).toBeVisible()

  for (const binding of fixtures.bindings) {
    const response = await request.get(
      `/api/v1/auth/oidc/${binding.bindingId}/start`,
      { maxRedirects: 0 },
    )
    expect(response.status()).toBe(404)
  }

  await page.getByRole('textbox', { name: /Email/ }).fill(
    requiredEnv('E2E_ADMIN_EMAIL'),
  )
  await page.getByRole('textbox', { name: /Password/ }).fill(
    requiredEnv('E2E_ADMIN_PASSWORD'),
  )
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(page).toHaveURL(/\/dashboard/, { timeout: 30_000 })
  expect(
    await page.evaluate(() => localStorage.getItem('pingwaf.token')),
  ).toBeTruthy()
})
