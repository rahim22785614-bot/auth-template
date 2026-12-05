import * as argon2 from "argon2";
import { createHash, randomBytes, randomInt } from "node:crypto";

/** Password hashing with Argon2id — never store a plain password. */
export async function hashPassword(password: string): Promise<string> {
  return argon2.hash(password, { type: argon2.argon2id });
}

export async function verifyPassword(hash: string, password: string): Promise<boolean> {
  try {
    return await argon2.verify(hash, password);
  } catch {
    return false;
  }
}

/** One-way hash for tokens / OTP codes stored in the database. */
export function sha256(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString("hex");
}

/** 6-digit OTP code, e.g. "483920". */
export function generateOtpCode(): string {
  return String(randomInt(100000, 1000000));
}
