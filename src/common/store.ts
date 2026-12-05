/**
 * Storage interfaces + in-memory implementations.
 *
 * The template runs with zero setup (no Mongo/Redis needed).
 * To use it in a real project, implement the same interfaces with
 * Mongoose (users) and Redis (OTP / refresh tokens) — saraha already
 * has both — and pass your implementations to createApp().
 */

export type Role = "user" | "admin";

export interface User {
  id: string;
  name: string;
  email: string;
  passwordHash: string;
  emailVerified: boolean;
  role: Role;
  failedLoginAttempts: number;
  lockedUntil: number | null; // epoch ms, null = not locked
  createdAt: Date;
}

export interface UserStore {
  findByEmail(email: string): Promise<User | null>;
  findById(id: string): Promise<User | null>;
  create(user: Omit<User, "id" | "createdAt">): Promise<User>;
  update(user: User): Promise<User>;
}

export interface RefreshTokenRecord {
  tokenHash: string;
  userId: string;
  expiresAt: number; // epoch ms
  revoked: boolean;
  replacedByHash: string | null;
}

export interface RefreshTokenStore {
  create(record: RefreshTokenRecord): Promise<void>;
  findByHash(tokenHash: string): Promise<RefreshTokenRecord | null>;
  revokeByHash(tokenHash: string): Promise<void>;
  revokeAllForUser(userId: string): Promise<void>;
}

export interface OtpRecord {
  codeHash: string;
  expiresAt: number;
  attempts: number;
  resendAfter: number; // epoch ms — earliest time a new code may be sent
}

export interface OtpStore {
  get(email: string): Promise<OtpRecord | null>;
  set(email: string, record: OtpRecord): Promise<void>;
  delete(email: string): Promise<void>;
}

export interface ResetTokenRecord {
  tokenHash: string;
  userId: string;
  expiresAt: number;
  used: boolean;
}

export interface ResetTokenStore {
  create(record: ResetTokenRecord): Promise<void>;
  findByHash(tokenHash: string): Promise<ResetTokenRecord | null>;
  markUsed(tokenHash: string): Promise<void>;
  deleteForUser(userId: string): Promise<void>;
}

let idCounter = 0;
function nextId(): string {
  idCounter += 1;
  return `user_${Date.now().toString(36)}_${idCounter}`;
}

export class MemoryUserStore implements UserStore {
  private byId = new Map<string, User>();
  private byEmail = new Map<string, User>();

  async findByEmail(email: string): Promise<User | null> {
    return this.byEmail.get(email.toLowerCase()) ?? null;
  }

  async findById(id: string): Promise<User | null> {
    return this.byId.get(id) ?? null;
  }

  async create(user: Omit<User, "id" | "createdAt">): Promise<User> {
    const created: User = { ...user, id: nextId(), createdAt: new Date() };
    this.byId.set(created.id, created);
    this.byEmail.set(created.email.toLowerCase(), created);
    return created;
  }

  async update(user: User): Promise<User> {
    this.byId.set(user.id, user);
    this.byEmail.set(user.email.toLowerCase(), user);
    return user;
  }
}

export class MemoryRefreshTokenStore implements RefreshTokenStore {
  private tokens = new Map<string, RefreshTokenRecord>();

  async create(record: RefreshTokenRecord): Promise<void> {
    this.tokens.set(record.tokenHash, record);
  }

  async findByHash(tokenHash: string): Promise<RefreshTokenRecord | null> {
    return this.tokens.get(tokenHash) ?? null;
  }

  async revokeByHash(tokenHash: string): Promise<void> {
    const record = this.tokens.get(tokenHash);
    if (record) record.revoked = true;
  }

  async revokeAllForUser(userId: string): Promise<void> {
    for (const record of this.tokens.values()) {
      if (record.userId === userId) record.revoked = true;
    }
  }
}

export class MemoryOtpStore implements OtpStore {
  private codes = new Map<string, OtpRecord>();

  async get(email: string): Promise<OtpRecord | null> {
    return this.codes.get(email.toLowerCase()) ?? null;
  }

  async set(email: string, record: OtpRecord): Promise<void> {
    this.codes.set(email.toLowerCase(), record);
  }

  async delete(email: string): Promise<void> {
    this.codes.delete(email.toLowerCase());
  }
}

export class MemoryResetTokenStore implements ResetTokenStore {
  private tokens = new Map<string, ResetTokenRecord>();

  async create(record: ResetTokenRecord): Promise<void> {
    this.tokens.set(record.tokenHash, record);
  }

  async findByHash(tokenHash: string): Promise<ResetTokenRecord | null> {
    return this.tokens.get(tokenHash) ?? null;
  }

  async markUsed(tokenHash: string): Promise<void> {
    const record = this.tokens.get(tokenHash);
    if (record) record.used = true;
  }

  async deleteForUser(userId: string): Promise<void> {
    for (const [hash, record] of this.tokens.entries()) {
      if (record.userId === userId) this.tokens.delete(hash);
    }
  }
}
