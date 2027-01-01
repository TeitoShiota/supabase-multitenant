import * as React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it, vi } from 'vitest'

/**
 * Reviewer attack (spec for the builder, RED on e9b62e7): "Try again" must retry the SERVER render.
 * reset() alone re-renders from the RSC payload the browser already holds, which carries the
 * server error, so the button sends no request and can never recover (live: 0 RSC requests after
 * the click, both after a full load and after client navigation). Next's documented fix is
 * startTransition(() => { router.refresh(); reset() }).
 */

const refresh = vi.fn()
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), refresh }),
  usePathname: () => '/',
}))
;(globalThis as { React?: unknown }).React = React

describe('error page (review): Try again retries the server render', () => {
  it('clicking Try again calls router.refresh() and reset()', async () => {
    const { default: ErrorPage } = await import('@/app/error')
    const reset = vi.fn()
    // Find the button's onClick by rendering the element tree without a DOM.
    const tree = ErrorPage({ error: new Error('x'), reset }) as React.ReactElement
    const buttons: React.ReactElement[] = []
    const collect = (node: unknown) => {
      if (!node || typeof node !== 'object') return
      if (Array.isArray(node)) return node.forEach(collect)
      const el = node as React.ReactElement<{ children?: unknown; onClick?: () => void }>
      if (el.type === 'button') buttons.push(el)
      collect(el.props?.children)
    }
    collect(tree)
    const retry = buttons.find((b) => renderToStaticMarkup(b).includes('Try again'))
    expect(retry, 'Try again button').toBeDefined()
    ;(retry!.props as { onClick: () => void }).onClick()
    await new Promise((r) => setTimeout(r, 0))
    expect(refresh, 'router.refresh() re-requests the server render').toHaveBeenCalled()
    expect(reset).toHaveBeenCalled()
  })
})
