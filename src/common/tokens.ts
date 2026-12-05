import jwt from "jsonwebtoken";
import { config } from "../config";
import { randomToken, sha256 } from "./security";
import type { RefreshTokenStore, Role } from "./store";

export interface AccessTokenPayload {
  sub: string;
  role: Role;
}

export function signAccessToken(userId: string, role: Role): string {
  const payload: AccessTokenPayload = { sub: userId, role };
  return jwt.sign(payload, config.jwtAccessSecret, {
    expiresIn: `${config.accessTokenTtlMinutes}m`,
  });
}

export function verifyAccessToken(token: string): AccessTokenPayload {
  return jwt.verify(token, config.jwtAccessSecret) as AccessTokenPayload;
}

export interface RefreshTokenPair {
  /** Raw refresh token — send to the client once, store only its hash. */
  token: string;
  tokenHash: string;
  expiresAt: number;
}

/** Issue a refresh token and persist only its SHA-256 hash. */
export async function issueRefreshToken(
  store: RefreshTokenStore,
  userId: string,
): Promise<RefreshTokenPair> {
  const token = randomToken(32);
  const tokenHash = sha256(token);
  const expiresAt = Date.now() + config.refreshTokenTtlDays * 24 * 60 * 60 * 1000;
  await store.create({ tokenHash, userId, expiresAt, revoked: false, replacedByHash: null });
  return { token, tokenHash, expiresAt };
}
