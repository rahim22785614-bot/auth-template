import cors from "cors";
import express, { type Express, type NextFunction, type Request, type Response } from "express";
import rateLimit from "express-rate-limit";
import helmet from "helmet";
import { config } from "./config";
import { authRouter } from "./auth/auth.routes";
import type { AuthDeps } from "./auth/auth.service";
import { ApiError } from "./common/errors";
import { ConsoleMailer, type Mailer } from "./common/mailer";
import {
  MemoryOtpStore,
  MemoryRefreshTokenStore,
  MemoryResetTokenStore,
  MemoryUserStore,
  type OtpStore,
  type RefreshTokenStore,
  type ResetTokenStore,
  type UserStore,
} from "./common/store";

export interface AppDeps {
  users?: UserStore;
  refreshTokens?: RefreshTokenStore;
  otps?: OtpStore;
  resetTokens?: ResetTokenStore;
  mailer?: Mailer;
}

export function createApp(deps: AppDeps = {}): Express {
  const authDeps: AuthDeps = {
    users: deps.users ?? new MemoryUserStore(),
    refreshTokens: deps.refreshTokens ?? new MemoryRefreshTokenStore(),
    otps: deps.otps ?? new MemoryOtpStore(),
    resetTokens: deps.resetTokens ?? new MemoryResetTokenStore(),
    mailer: deps.mailer ?? new ConsoleMailer(),
  };

  const app = express();
  app.use(helmet());
  app.use(cors({ origin: config.corsOrigin === "*" ? true : config.corsOrigin.split(",") }));
  app.use(express.json({ limit: "10kb" }));

  // Rate limits on the abuse-prone endpoints (disabled in tests).
  if (config.nodeEnv !== "test") {
    const loginLimiter = rateLimit({
      windowMs: 15 * 60 * 1000,
      limit: 10,
      message: { message: "Too many login attempts — try again in 15 minutes" },
      standardHeaders: "draft-7",
    });
    const otpLimiter = rateLimit({
      windowMs: 15 * 60 * 1000,
      limit: 20,
      message: { message: "Too many requests — try again later" },
      standardHeaders: "draft-7",
    });
    app.use("/api/auth/login", loginLimiter);
    app.use("/api/auth/forgot-password", otpLimiter);
    app.use("/api/auth/resend-otp", otpLimiter);
  }

  app.get("/health", (_req, res) => res.json({ status: "ok" }));
  app.use("/api/auth", authRouter(authDeps));

  app.use((_req, _res, next) => next(new ApiError(404, "Route not found")));

  // Central error handler — never leak stack traces or passwords.
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof ApiError) {
      res.status(err.status).json({ message: err.message });
      return;
    }
    // eslint-disable-next-line no-console
    console.error(err);
    res.status(500).json({ message: "Internal server error" });
  });

  return app;
}
