import "dotenv/config";

function required(name: string, fallback?: string): string {
  const value = process.env[name] ?? fallback;
  if (!value) throw new Error(`Missing env var ${name} — copy .env.example to .env`);
  return value;
}

function num(name: string, fallback: number): number {
  const raw = process.env[name];
  if (!raw) return fallback;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed)) throw new Error(`Env var ${name} must be a number`);
  return parsed;
}

export const config = {
  port: num("PORT", 3000),
  nodeEnv: process.env.NODE_ENV ?? "development",
  isProduction: process.env.NODE_ENV === "production",
  jwtAccessSecret: required("JWT_ACCESS_SECRET", "dev-only-access-secret-change-me-123456"),
  jwtRefreshSecret: required("JWT_REFRESH_SECRET", "dev-only-refresh-secret-change-me-123456"),
  accessTokenTtlMinutes: num("ACCESS_TOKEN_TTL_MINUTES", 15),
  refreshTokenTtlDays: num("REFRESH_TOKEN_TTL_DAYS", 7),
  corsOrigin: process.env.CORS_ORIGIN ?? "*",
  otpTtlMinutes: num("OTP_TTL_MINUTES", 10),
  otpMaxAttempts: num("OTP_MAX_ATTEMPTS", 5),
  otpResendSeconds: num("OTP_RESEND_SECONDS", 60),
  loginMaxAttempts: num("LOGIN_MAX_ATTEMPTS", 5),
  loginLockMinutes: num("LOGIN_LOCK_MINUTES", 15),
};

if (!config.isProduction) {
  // eslint-disable-next-line no-console
  console.warn("[auth-template] Running with dev defaults — set real JWT secrets in .env before any real use.");
}
