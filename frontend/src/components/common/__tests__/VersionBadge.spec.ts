import { enableAutoUnmount, mount } from '@vue/test-utils'
import { createPinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { BuildMetadata } from '@/api/admin/system'
import VersionBadge from '../VersionBadge.vue'

const authStore = { isAdmin: false }
const buildMetadata: BuildMetadata = {
  build_tag: 'parity-v0226-r31-a1b2c3d4',
  commit: 'a1b2c3d4e5f60123456789abcdef012345678901',
  build_date: '2026-11-30T12:34:56Z'
}
const appStore = {
  currentVersion: '0.2.26',
  latestVersion: '0.2.27',
  versionLoading: false,
  hasUpdate: true,
  releaseInfo: null,
  buildType: 'source',
  buildMetadata: {} as BuildMetadata,
  fetchVersion: vi.fn()
}

vi.mock('@/stores', () => ({
  useAuthStore: () => authStore,
  useAppStore: () => appStore
}))
vi.mock('vue-i18n', async () => {
  const actual = await vi.importActual<typeof import('vue-i18n')>('vue-i18n')
  return { ...actual, useI18n: () => ({ t: (key: string) => key }) }
})

const mountBadge = () => mount(VersionBadge, {
  props: { version: '0.2.25' },
  global: { plugins: [createPinia()], stubs: { Icon: true } }
})

enableAutoUnmount(afterEach)
afterEach(() => vi.unstubAllEnvs())

describe('VersionBadge display version', () => {
  beforeEach(() => {
    authStore.isAdmin = false
    appStore.buildMetadata = {}
    appStore.fetchVersion.mockClear()
    vi.stubEnv('VITE_DISPLAY_VERSION', '')
  })

  it('shows the configured release label for regular users', () => {
    vi.stubEnv('VITE_DISPLAY_VERSION', ' 0.2.24-r27 ')
    expect(mountBadge().text()).toBe('0.2.24-r27')
  })

  it('shows the running revision and full build details to administrators', async () => {
    authStore.isAdmin = true
    appStore.buildMetadata = buildMetadata
    vi.stubEnv('VITE_DISPLAY_VERSION', '0.2.24-r27')
    const wrapper = mountBadge()
    const badge = wrapper.get('button')
    expect(badge.text()).toBe('v0.2.26 · r31')
    expect(badge.attributes('title')).toContain(buildMetadata.build_tag)
    expect(badge.attributes('title')).toContain('a1b2c3d4')
    expect(badge.attributes('title')).toContain(buildMetadata.build_date)

    await badge.trigger('click')
    expect(wrapper.text()).toContain('v0.2.26')
    expect(wrapper.text()).toContain('v0.2.27')
    const details = wrapper.findAll('dd')
    expect(details.map((detail) => detail.text())).toEqual([
      buildMetadata.build_tag,
      'a1b2c3d4',
      buildMetadata.build_date
    ])
    expect(details[1].attributes('title')).toBe(buildMetadata.commit)
  })

  it('shows the version without a suffix and omits missing metadata', async () => {
    authStore.isAdmin = true
    appStore.buildMetadata = { build_date: buildMetadata.build_date }
    const wrapper = mountBadge()
    const badge = wrapper.get('button')
    expect(badge.text()).toBe('v0.2.26')
    expect(badge.attributes('title')).not.toContain('version.buildTag')
    expect(badge.attributes('title')).not.toContain('version.commit')
    await badge.trigger('click')
    expect(wrapper.findAll('dt').map((label) => label.text())).toEqual(['version.buildDate'])
  })

  it('shows the full tag in details when it has no revision segment', async () => {
    authStore.isAdmin = true
    appStore.buildMetadata = { build_tag: 'custom-build' }
    const wrapper = mountBadge()
    const badge = wrapper.get('button')
    expect(badge.text()).toBe('v0.2.26')
    await badge.trigger('click')
    expect(wrapper.get('dd').text()).toBe('custom-build')
  })

  it('only shows the public version to regular users even with cached build details', () => {
    appStore.buildMetadata = buildMetadata
    const wrapper = mountBadge()
    expect(wrapper.text()).toBe('v0.2.25')
    expect(wrapper.find('button').exists()).toBe(false)
    expect(wrapper.find('[title]').exists()).toBe(false)
    expect(appStore.fetchVersion).not.toHaveBeenCalled()
  })
})
