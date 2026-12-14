// Regression: workerd's native fetch throws "Illegal invocation" when it is called with a `this` other than
// globalThis/undefined. ResendEmailSender used to call `this.fetchImpl(...)`, which broke every magic link in
// production while the tests (plain fakes) passed. This fake fetch behaves like the native one.
import { describe, expect, it } from 'vitest'
import { RESEND_URL, ResendEmailSender } from '../src/email.ts'

function nativeLikeFetch(calls: { url: string; init: RequestInit | undefined }[]): typeof fetch {
  return function (this: unknown, input: RequestInfo | URL, init?: RequestInit) {
    if (this !== undefined && this !== globalThis) throw new TypeError('Illegal invocation: function called with incorrect `this` reference.')
    calls.push({ url: String(input), init })
    return Promise.resolve(new Response('{"id":"x"}', { status: 200 }))
  } as typeof fetch
}

describe('ResendEmailSender', () => {
  it('calls fetch as a plain function (no Illegal invocation in workerd)', async () => {
    const calls: { url: string; init: RequestInit | undefined }[] = []
    const sender = new ResendEmailSender('re_test', 'Example <login@example.com>', nativeLikeFetch(calls))
    await sender.send({ to: 'a@example.com', subject: 's', text: 't', html: '<p>h</p>' })
    expect(calls).toHaveLength(1)
    expect(calls[0].url).toBe(RESEND_URL)
    expect(new Headers(calls[0].init?.headers).get('authorization')).toBe('Bearer re_test')
  })

  it('works with the real global fetch binding of this runtime', async () => {
    // Uses the default (globalThis.fetch) but intercepts it, keeping the native `this` rules of the runtime.
    const original = globalThis.fetch
    let called = false
    globalThis.fetch = function (this: unknown) {
      if (this !== undefined && this !== globalThis) throw new TypeError('Illegal invocation')
      called = true
      return Promise.resolve(new Response('{}', { status: 200 }))
    } as typeof fetch
    try {
      await new ResendEmailSender('re_test', 'Example <login@example.com>', globalThis.fetch).send({ to: 'a@example.com', subject: 's', text: 't', html: 'h' })
      expect(called).toBe(true)
    } finally {
      globalThis.fetch = original
    }
  })

  it('throws with the status only when Resend refuses', async () => {
    const refusing = (() => Promise.resolve(new Response('{"message":"contains the link"}', { status: 422 }))) as typeof fetch
    await expect(new ResendEmailSender('k', 'f', refusing).send({ to: 'a@example.com', subject: 's', text: 't', html: 'h' }))
      .rejects.toThrow(/^Resend answered 422$/)
  })
})
