import { Router, type Request, type Response } from "express";
import { z } from "zod";
import { ApiError } from "../common/errors";
import { authMiddleware, requireRole, type AuthedRequest } from "../common/middleware";
import type { AuthDeps } from "./auth.service";
import * as service from "./auth.service";
import {
  emailOnlySchema,
  forgotPasswordSchema,
  loginSchema,
  refreshSchema,
  registerSchema,
  resetPasswordSchema,
  verifyEmailSchema,
} from "./validation";

type Handler = (req: Request, res: Response) => Promise<void>;

function validateBody<T extends z.ZodTypeAny>(schema: T) {
  return (req: Request, _res: Response, next: (err?: unknown) => void): void => {
    const result = schema.safeParse(req.body);
    if (!result.success) {
      next(new ApiError(400, result.error.issues.map((i) => i.message).join("; ")));
      return;
    }
    req.body = result.data;
    next();
  };
}

function wrap(handler: Handler) {
  return (req: Request, res: Response, next: (err?: unknown) => void): void => {
    handler(req, res).catch(next);
  };
}

export function authRouter(deps: AuthDeps): Router {
  const router = Router();

  router.post(
    "/register",
    validateBody(registerSchema),
    wrap(async (req, res) => {
      const result = await service.register(deps, req.body);
      res.status(201).json(result);
    }),
  );

  router.post(
    "/verify-email",
    validateBody(verifyEmailSchema),
    wrap(async (req, res) => {
      const user = await service.verifyEmail(deps, req.body.email, req.body.code);
      res.json({ user });
    }),
  );

  router.post(
    "/resend-otp",
    validateBody(emailOnlySchema),
    wrap(async (req, res) => {
      res.json(await service.resendOtp(deps, req.body.email));
    }),
  );

  router.post(
    "/login",
    validateBody(loginSchema),
    wrap(async (req, res) => {
      res.json(await service.login(deps, req.body));
    }),
  );

  router.post(
    "/refresh",
    validateBody(refreshSchema),
    wrap(async (req, res) => {
      res.json(await service.refresh(deps, req.body.refreshToken));
    }),
  );

  router.post(
    "/logout",
    validateBody(refreshSchema),
    wrap(async (req, res) => {
      await service.logout(deps, req.body.refreshToken);
      res.json({ message: "Logged out" });
    }),
  );

  router.post(
    "/forgot-password",
    validateBody(forgotPasswordSchema),
    wrap(async (req, res) => {
      const result = await service.forgotPassword(deps, req.body.email);
      // Same response whether the email exists or not.
      res.json({ message: "If an account exists, a reset link was sent", ...result });
    }),
  );

  router.post(
    "/reset-password",
    validateBody(resetPasswordSchema),
    wrap(async (req, res) => {
      await service.resetPassword(deps, req.body.token, req.body.newPassword);
      res.json({ message: "Password reset successfully" });
    }),
  );

  router.get("/me", authMiddleware, (req: AuthedRequest, res: Response) => {
    res.json({ user: req.user });
  });

  // Example of a role-protected route.
  router.get("/admin/ping", authMiddleware, requireRole("admin"), (_req, res) => {
    res.json({ message: "Hello, admin" });
  });

  return router;
}
