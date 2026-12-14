import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, it, vi } from 'vitest'
import { api } from '@/api'
import { SettingsPage } from '@/pages/SettingsPage'
import { renderWithProviders } from '@/test/utils'

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ analyst: { role: 'admin' } }),
}))

it('discovers and saves a model using the custom provider form', async () => {
  vi.spyOn(api.integrations, 'list').mockResolvedValue([])
  vi.spyOn(api.integrations, 'types').mockResolvedValue([])
  vi.spyOn(api.tenants, 'list').mockResolvedValue([])
  vi.spyOn(api.aiConnections, 'list').mockResolvedValue([])
  vi.spyOn(api.aiSettings, 'get').mockResolvedValue({
    policy: { severity_updates: true },
    provider_source: null, default_agent: null, agents: [], catalog_error: null,
    supports_triage: true, mcp_endpoints: [],
  })
  const load = vi.spyOn(api.aiConnections, 'models').mockResolvedValue({
    models: ['proxy-model'], source: 'endpoint',
  })
  const save = vi.spyOn(api.aiConnections, 'create').mockResolvedValue({
    id: 'ai-1', integration_type: 'ai_triage_provider', name: 'AI Triage Provider', enabled: true,
    partner: null, health_status: null, last_health_check: null, created_at: '',
  })
  const user = userEvent.setup()
  renderWithProviders(<SettingsPage />)
  await user.click(screen.getByRole('button', { name: 'AI', exact: true }))
  await user.click(await screen.findByRole('button', { name: 'Add connection' }))
  await user.selectOptions(screen.getByRole('combobox'), 'ai_triage_provider')
  expect(screen.queryByText('Sample config')).not.toBeInTheDocument()
  await user.selectOptions(screen.getByLabelText('Provider'), 'custom')
  await user.type(screen.getByLabelText('Base URL'), 'https://gateway.example.test/v1')
  await user.type(screen.getByLabelText('API key or token'), 'test-key')
  await user.click(screen.getByRole('button', { name: 'Load models' }))
  expect(load).toHaveBeenCalledWith({
    provider: 'custom', base_url: 'https://gateway.example.test/v1', auth_mode: 'bearer', api_key: 'test-key',
  }, null)
  await user.selectOptions(await screen.findByLabelText('Add discovered model'), 'proxy-model')
  await user.click(screen.getByRole('button', { name: 'Create', exact: true }))
  await waitFor(() => expect(save).toHaveBeenCalledWith(expect.objectContaining({
    config: expect.objectContaining({ models: ['proxy-model'], enabled_models: ['proxy-model'] }),
  })))
})
