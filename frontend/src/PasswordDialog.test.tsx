import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import PasswordDialog from './PasswordDialog'

afterEach(cleanup)

const target = { id: 'u1', email: 'someone@example.test' }

function setup(self: boolean, api = vi.fn().mockResolvedValue({})) {
  const done = vi.fn()
  render(<PasswordDialog language="en" target={target} self={self} apiRequest={api} onClose={vi.fn()} onDone={done} />)
  return { api, done }
}

describe('PasswordDialog', () => {
  it('returns escaped focus to the first or last enabled control by Tab direction', () => {
    setup(true)
    render(<button>Outside</button>)
    const outside = screen.getByRole('button', { name: 'Outside' })

    outside.focus()
    expect(document.activeElement).toBe(outside)
    expect(fireEvent.keyDown(outside, { key: 'Tab' })).toBe(false)
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Close' }))

    outside.focus()
    expect(document.activeElement).toBe(outside)
    expect(fireEvent.keyDown(outside, { key: 'Tab', shiftKey: true })).toBe(false)
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Cancel' }))
  })

  it('blocks both Tab directions safely when all controls are disabled', () => {
    setup(true)
    const dialog = screen.getByRole('dialog')
    screen.getByLabelText('Your current password').blur()
    dialog.querySelectorAll<HTMLInputElement | HTMLButtonElement>('input, button').forEach(control => {
      control.disabled = true
    })
    for (const shiftKey of [false, true]) {
      expect(fireEvent.keyDown(document.body, { key: 'Tab', shiftKey })).toBe(false)
    }
  })

  it('wraps Tab and Shift+Tab at the enabled controls of each step', async () => {
    setup(true)
    const button = (name: string) => screen.getByRole('button', { name })
    const close = button('Close')
    function checkBounds(last: HTMLElement) {
      last.focus()
      expect(fireEvent.keyDown(last, { key: 'Tab' })).toBe(false)
      expect(document.activeElement).toBe(close)
      expect(fireEvent.keyDown(close, { key: 'Tab', shiftKey: true })).toBe(false)
      expect(document.activeElement).toBe(last)
    }

    const current = screen.getByLabelText('Your current password')
    expect(document.activeElement).toBe(current)
    expect(fireEvent.keyDown(current, { key: 'Tab' })).toBe(true)
    checkBounds(button('Cancel'))
    fireEvent.change(current, { target: { value: 'Old-password-123' } })
    checkBounds(button('Continue'))
    fireEvent.click(button('Continue'))
    const next = await screen.findByLabelText('New password')
    expect(document.activeElement).toBe(next)
    checkBounds(button('Back'))
    fireEvent.change(next, { target: { value: 'Brand-new-pass-456' } })
    fireEvent.change(screen.getByLabelText('Repeat the new password'), { target: { value: 'Brand-new-pass-456' } })
    checkBounds(button('Save password'))
  })

  it('asks for the administrator password first, then sets the new one', async () => {
    const { api, done } = setup(false)
    expect(screen.queryByLabelText('New password')).toBeNull()
    fireEvent.change(screen.getByLabelText('Your own administrator password'), { target: { value: 'Admin-pass-12345' } })
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
    await waitFor(() => expect(screen.getByLabelText('New password')).toBeTruthy())
    expect(api).toHaveBeenCalledWith('/auth/verify-password', {
      method: 'POST',
      body: JSON.stringify({ current_password: 'Admin-pass-12345' }),
    })
    fireEvent.change(screen.getByLabelText('New password'), { target: { value: 'Brand-new-pass-456' } })
    fireEvent.change(screen.getByLabelText('Repeat the new password'), { target: { value: 'Brand-new-pass-456' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save password' }))
    await waitFor(() => expect(done).toHaveBeenCalled())
    expect(api).toHaveBeenCalledWith('/users/u1', {
      method: 'PATCH',
      body: JSON.stringify({ password: 'Brand-new-pass-456', confirm_password: 'Admin-pass-12345' }),
    })
  })

  it('stops at step 1 with an error when the password is wrong', async () => {
    const api = vi.fn().mockRejectedValue(new Error('Current password is incorrect'))
    setup(true, api)
    fireEvent.change(screen.getByLabelText('Your current password'), { target: { value: 'wrong-password-1' } })
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
    await waitFor(() => expect(screen.getByRole('alert').textContent).toMatch(/incorrect/))
    expect(screen.queryByLabelText('New password')).toBeNull()
    expect(api).toHaveBeenCalledTimes(1)
    expect(api.mock.calls[0][0]).toBe('/auth/verify-password')
  })

  it('uses the self-service endpoint for one’s own account', async () => {
    const api = vi.fn().mockResolvedValue({})
    const { done } = setup(true, api)
    fireEvent.change(screen.getByLabelText('Your current password'), { target: { value: 'Old-password-123' } })
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
    await waitFor(() => expect(screen.getByLabelText('New password')).toBeTruthy())
    fireEvent.change(screen.getByLabelText('New password'), { target: { value: 'Brand-new-pass-456' } })
    fireEvent.change(screen.getByLabelText('Repeat the new password'), { target: { value: 'Brand-new-pass-456' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save password' }))
    await waitFor(() => expect(done).toHaveBeenCalled())
    expect(api).toHaveBeenLastCalledWith('/auth/password', {
      method: 'POST',
      body: JSON.stringify({ current_password: 'Old-password-123', new_password: 'Brand-new-pass-456' }),
    })
  })
})
