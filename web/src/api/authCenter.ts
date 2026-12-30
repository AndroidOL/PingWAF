import { apiClient } from './client'
import type {
  AuthCenterBinding,
  AuthCenterConnectionTest,
  AuthCenterConsumerBinding,
  AuthCenterConsumerKind,
  AuthCenterPlugin,
  AuthCenterProvider,
  AuthCenterSettings,
  CreateAuthCenterBindingRequest,
  CreateAuthCenterProviderRequest,
  UpdateAuthCenterBindingRequest,
  UpdateAuthCenterProviderRequest,
  UpdateAuthCenterSettingsRequest,
} from './types'

/** Identity center management API — `/api/v1/auth-center`. */
export const authCenterApi = {
  settings: () => apiClient.get<AuthCenterSettings>('/auth-center/settings'),
  updateSettings: (data: UpdateAuthCenterSettingsRequest) =>
    apiClient.put<AuthCenterSettings>('/auth-center/settings', data),

  plugins: () => apiClient.get<{ plugins: AuthCenterPlugin[] }>('/auth-center/plugins'),

  providers: () => apiClient.get<AuthCenterProvider[]>('/auth-center/providers'),
  provider: (id: string) =>
    apiClient.get<AuthCenterProvider>(`/auth-center/providers/${id}`),
  createProvider: (data: CreateAuthCenterProviderRequest) =>
    apiClient.post<AuthCenterProvider>('/auth-center/providers', data),
  updateProvider: (id: string, data: UpdateAuthCenterProviderRequest) =>
    apiClient.put<AuthCenterProvider>(`/auth-center/providers/${id}`, data),
  deleteProvider: (id: string) =>
    apiClient.delete<{ deleted: boolean }>(`/auth-center/providers/${id}`),
  testProvider: (id: string) =>
    apiClient.post<AuthCenterConnectionTest>(`/auth-center/providers/${id}/test`),

  bindings: (query?: {
    consumer_kind?: AuthCenterConsumerKind
    consumer_id?: string
  }) => apiClient.get<AuthCenterBinding[]>('/auth-center/bindings', { query }),
  binding: (id: string) =>
    apiClient.get<AuthCenterBinding>(`/auth-center/bindings/${id}`),
  createBinding: (data: CreateAuthCenterBindingRequest) =>
    apiClient.post<AuthCenterBinding>('/auth-center/bindings', data),
  updateBinding: (id: string, data: UpdateAuthCenterBindingRequest) =>
    apiClient.put<AuthCenterBinding>(`/auth-center/bindings/${id}`, data),
  deleteBinding: (id: string) =>
    apiClient.delete<{ deleted: boolean }>(`/auth-center/bindings/${id}`),
  testBinding: (id: string) =>
    apiClient.post<AuthCenterConnectionTest>(`/auth-center/bindings/${id}/test`),

  siteBindings: (siteId: string) =>
    apiClient.get<AuthCenterConsumerBinding[]>(
      `/auth-center/consumers/site/${siteId}/bindings`,
    ),
  consoleBindings: () =>
    apiClient.get<AuthCenterConsumerBinding[]>('/auth-center/consumers/console/bindings'),
  portalBindings: () =>
    apiClient.get<AuthCenterConsumerBinding[]>('/auth-center/consumers/portal/bindings'),
}

export const authCenterKeys = {
  all: ['auth-center'] as const,
  settings: ['auth-center', 'settings'] as const,
  plugins: ['auth-center', 'plugins'] as const,
  providers: ['auth-center', 'providers'] as const,
  bindings: ['auth-center', 'bindings'] as const,
}
