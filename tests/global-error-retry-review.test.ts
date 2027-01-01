import * as React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack: global-error replaces the whole document when the root layout throws, so its
 * Try again must start a fresh document load. A button that does nothing (or only re-renders the
 * broken tree) leaves the user stuck on the fallback. The review mutant `onClick={undefined}`
 * passed every earlier test; this one clicks the button and checks that a reload is requested.
 */

;(globalThis as { React?: unknown }).React = React

type El = React.ReactElement<{ children?: unknown; onClick?: () => void }>

function buttons(node: unknown, out: El[] = []): El[] {
  if (!node || typeof node !== 'object') return out
  if (Array.isArray(node)) {
    node.forEach((n) => buttons(n, out))
    return out
  }
  const el = node as El
  if (el.type === 'button') out.push(el)
  buttons(el.props?.children, out)
  return out
}

describe('global error page (review): Try again starts a fresh load', () => {
  it('clicking Try again reloads the document', async () => {
    const { default: GlobalError } = await import('@/app/global-error')
    const reload = vi.fn()
    const assign = vi.fn()
    const replace = vi.fn()
    vi.stubGlobal('window', { location: { reload, assign, replace, href: 'http://panel.test/docs' } })
    try {
      const Component = GlobalError as unknown as (p: { error: Error; reset: () => void }) => React.ReactElement
      const reset = vi.fn()
      const retry = buttons(Component({ error: new Error('x'), reset })).find((b) =>
        renderToStaticMarkup(b).includes('Try again'),
      )
      expect(retry, 'Try again button').toBeDefined()
      expect(typeof retry!.props.onClick, 'Try again has a click handler').toBe('function')
      retry!.props.onClick!()
      const loads = reload.mock.calls.length + assign.mock.calls.length + replace.mock.calls.length
      expect(loads, 'a fresh document load is requested').toBeGreaterThan(0)
    } finally {
      vi.unstubAllGlobals()
    }
  })
})
