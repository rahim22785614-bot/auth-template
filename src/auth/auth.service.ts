import { config } from "../config";
import { ApiError, badRequest, conflict, tooManyRequests, unauthorized } from "../common/errors";
import type { Mailer } from "../common/mailer";
import { generateOtpCode, hashPassword, randomToken, sha256, verifyPassword } from "../common/security";
import type { OtpStore, RefreshTokenStore, ResetTokenStore, Role, User, UserStore } from "../common/store";
import { issueRefreshToken, signAccessToken } from "../common/tokens";

export interface AuthDeps {
  users: UserStore;
  refreshTokens: RefreshTokenStore;
  otps: OtpStore;
  resetTokens: ResetTokenStore;
  mailer: Mailer;
}

export interface PublicUser {
  id: string;
  name: string;
  email: string;
  emailVerified: boolean;
  role: Role;
}

export function toPublicUser(user: User): PublicUser {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    emailVerified: user.emailVerified,
    role: user.role,
  };
}

async function sendOtp(deps: AuthDeps, email: string): Promise<string> {
  const code = generateOtpCode();
  const now = Date.now();
  await deps.otps.set(email, {
    codeHash: sha256(code),
    expiresAt: now + config.otpTtlMinutes * 60 * 1000,
    attempts: 0,
    resendAfter: now + config.otpResendSeconds * 1000,
  });
  await deps.mailer.sendOtp(email, code);
  return code;
}

export async function register(
  deps: AuthDeps,
  input: { name: string; email: string; password: string },
): Promise<{ user: PublicUser; devOtp?: string }> {
  const existing = await deps.users.findByEmail(input.email);
  if (existing) throw conflict("Email already registered");

  const user = await deps.users.create({
    name: input.name,
    email: input.email,
    passwordHash: await hashPassword(input.password),
    emailVerified: false,
    role: "user",
    failedLoginAttempts: 0,
    lockedUntil: null,
  });

  const code = await sendOtp(deps, user.email);
  return { user: toPublicUser(user), ...(config.isProduction ? {} : { devOtp: code }) };
}

export async function verifyEmail(deps: AuthDeps, email: string, code: string): Promise<PublicUser> {
  const user = await deps.users.findByEmail(email);
  const record = await deps.otps.get(email);
  // Same message whether the user or the code is wrong — no user enumeration.
  if (!user || !record || record.expiresAt < Date.now()) {
    throw badRequest("Invalid or expired code");
  }
  if (record.attempts >= config.otpMaxAttempts) {
    await deps.otps.delete(email);
    throw tooManyRequests("Too many attempts — request a new code");
  }
  if (sha256(code) !== record.codeHash) {
    record.attempts += 1;
    await deps.otps.set(email, record);
    throw badRequest("Invalid or expired code");
  }
  await deps.otps.delete(email);
  user.emailVerified = true;
  await deps.users.update(user);
  return toPublicUser(user);
}

export async function resendOtp(deps: AuthDeps, email: string): Promise<{ devOtp?: string }> {
  const user = await deps.users.findByEmail(email);
  if (!user) throw badRequest("No account with this email");
  if (user.emailVerified) throw badRequest("Email is already verified");
  const existing = await deps.otps.get(email);
  if (existing && existing.resendAfter > Date.now()) {
    const waitSeconds = Math.ceil((existing.resendAfter - Date.now()) / 1000);
    throw tooManyRequests(`Please wait ${waitSeconds}s before requesting a new code`);
  }
  const code = await sendOtp(deps, email);
  return config.isProduction ? {} : { devOtp: code };
}

export async function login(
  deps: AuthDeps,
  input: { email: string; password: string },
): Promise<{ accessToken: string; refreshToken: string; user: PublicUser }> {
  const user = await deps.users.findByEmail(input.email);
  // Generic message — do not reveal whether the email exists.
  if (!user) throw unauthorized("Invalid email or password");
  if (user.lockedUntil && user.lockedUntil > Date.now()) {
    throw tooManyRequests("Account temporarily locked — too many failed attempts");
  }

  const ok = await verifyPassword(user.passwordHash, input.password);
  if (!ok) {
    user.failedLoginAttempts += 1;
    if (user.failedLoginAttempts >= config.loginMaxAttempts) {
      user.lockedUntil = Date.now() + config.loginLockMinutes * 60 * 1000;
      user.failedLoginAttempts = 0;
    }
    await deps.users.update(user);
    throw unauthorized("Invalid email or password");
  }

  user.failedLoginAttempts = 0;
  user.lockedUntil = null;
  await deps.users.update(user);

  if (!user.emailVerified) {
    throw new ApiError(403, "Please verify your email first");
  }

  const accessToken = signAccessToken(user.id, user.role);
  const refresh = await issueRefreshToken(deps.refreshTokens, user.id);
  return { accessToken, refreshToken: refresh.token, user: toPublicUser(user) };
}

export async function refresh(
  deps: AuthDeps,
  rawRefreshToken: string,
): Promise<{ accessToken: string; refreshToken: string }> {
  const tokenHash = sha256(rawRefreshToken);
  const record = await deps.refreshTokens.findByHash(tokenHash);
  if (!record) throw unauthorized("Invalid refresh token");

  // Reuse of a revoked/expired token = possible theft: kill every session.
  if (record.revoked || record.expiresAt < Date.now()) {
    await deps.refreshTokens.revokeAllForUser(record.userId);
    throw unauthorized("Invalid refresh token");
  }

  const user = await deps.users.findById(record.userId);
  if (!user) throw unauthorized("Invalid refresh token");

  // Rotation: old token dies, a new one is issued.
  await deps.refreshTokens.revokeByHash(tokenHash);
  const next = await issueRefreshToken(deps.refreshTokens, user.id);
  return { accessToken: signAccessToken(user.id, user.role), refreshToken: next.token };
}

export async function logout(deps: AuthDeps, rawRefreshToken: string): Promise<void> {
  await deps.refreshTokens.revokeByHash(sha256(rawRefreshToken));
}

export async function forgotPassword(
  deps: AuthDeps,
  email: string,
): Promise<{ devResetToken?: string }> {
  const user = await deps.users.findByEmail(email);
  // Always the same response — never reveal whether the email exists.
  if (!user) return {};
  await deps.resetTokens.deleteForUser(user.id);
  const token = randomToken(32);
  await deps.resetTokens.create({
    tokenHash: sha256(token),
    userId: user.id,
    expiresAt: Date.now() + 30 * 60 * 1000, // 30 minutes, single use
    used: false,
  });
  await deps.mailer.sendPasswordReset(email, token);
  return config.isProduction ? {} : { devResetToken: token };
}

export async function resetPassword(
  deps: AuthDeps,
  token: string,
  newPassword: string,
): Promise<void> {
  const record = await deps.resetTokens.findByHash(sha256(token));
  if (!record || record.used || record.expiresAt < Date.now()) {
    throw badRequest("Invalid or expired reset token");
  }
  const user = await deps.users.findById(record.userId);
  if (!user) throw badRequest("Invalid or expired reset token");

  user.passwordHash = await hashPassword(newPassword);
  user.failedLoginAttempts = 0;
  user.lockedUntil = null;
  await deps.users.update(user);
  await deps.resetTokens.markUsed(sha256(token));
  // A password change kills every existing session.
  await deps.refreshTokens.revokeAllForUser(user.id);
}
