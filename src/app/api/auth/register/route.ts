import { NextRequest, NextResponse } from 'next/server'
import { prisma } from '@/lib/db'
import { hashPassword } from '@/lib/auth'
import { validateNewPassword } from '@/lib/password-policy'

const MAX_EMAIL_LENGTH = 254
const MAX_NAME_LENGTH = 200
// One @, no whitespace or control characters. Real validation is the invitation / the mail itself.
const EMAIL_SHAPE = /^[^\s@\u0000-\u001f\u007f]+@[^\s@\u0000-\u001f\u007f]+\.[^\s@\u0000-\u001f\u007f]+$/

/**
 * Registration.
 *
 * The very first account bootstraps the panel and becomes its owner.
 * After that, registration is **invite-only**: a valid, unexpired invitation for
 * the exact address is the ticket in. That is what makes an invitation link
 * usable by someone who has no account yet.
 */
export async function POST(request: NextRequest) {
  try {
    let body: Record<string, unknown> | null
    try {
      body = await request.json()
    } catch {
      return NextResponse.json({ error: 'Request body must be valid JSON' }, { status: 400 })
    }
    const { email, password, name } = body ?? {}

    if (typeof email !== 'string' || !email.trim() || typeof password !== 'string' || !password) {
      return NextResponse.json({ error: 'Email and password are required' }, { status: 400 })
    }

    // Same normalisation as the sign-in, so the address registered is the address that can log in.
    const normalizedEmail = email.trim().toLowerCase()
    if (normalizedEmail.length > MAX_EMAIL_LENGTH || !EMAIL_SHAPE.test(normalizedEmail)) {
      return NextResponse.json({ error: 'Enter a valid email address' }, { status: 400 })
    }
    if (name !== undefined && name !== null && (typeof name !== 'string' || name.length > MAX_NAME_LENGTH)) {
      return NextResponse.json({ error: 'Name must be text of at most 200 characters' }, { status: 400 })
    }

    const check = validateNewPassword(password)
    if (!check.ok) {
      return NextResponse.json({ error: check.reason }, { status: 400 })
    }

    const userCount = await prisma.user.count()

    if (userCount > 0) {
      const invitation = await prisma.invitation.findFirst({
        where: {
          email: normalizedEmail,
          status: 'pending',
          expiresAt: { gt: new Date() },
        },
        select: { id: true },
      })

      if (!invitation) {
        return NextResponse.json(
          {
            error: 'Registration is invite-only.',
            hint: 'Ask an administrator to invite this email address first.',
          },
          { status: 403 }
        )
      }
    }

    const existingUser = await prisma.user.findUnique({
      where: { email: normalizedEmail },
    })
    if (existingUser) {
      return NextResponse.json({ error: 'User already exists' }, { status: 400 })
    }

    const hashedPassword = await hashPassword(password)

    // Only the bootstrapping account is a global owner; everyone else joins
    // through an organization membership.
    const user = await prisma.user.create({
      data: {
        email: normalizedEmail,
        password: hashedPassword,
        name: name || null,
        role: userCount === 0 ? 'owner' : 'member',
        emailVerified: new Date(),
      },
    })

    return NextResponse.json({
      user: { id: user.id, email: user.email, name: user.name, role: user.role },
    })
  } catch (error) {
    console.error('Register error:', error)
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 })
  }
}
