import type { NextFunction, Request, Response } from "express";
import { ApiError } from "../common/errors";
import { verifyAccessToken } from "../common/tokens";
import type { Role } from "../common/store";

export interface AuthedRequest extends Request {
  user?: { id: string; role: Role };
}

/** Verifies the Bearer access token and attaches req.user. */
export function authMiddleware(req: AuthedRequest, _res: Response, next: NextFunction): void {
  const header = req.headers.authorization;
  if (!header?.startsWith("Bearer ")) {
    next(new ApiError(401, "Missing or invalid Authorization header"));
    return;
  }
  try {
    const payload = verifyAccessToken(header.slice("Bearer ".length));
    req.user = { id: payload.sub, role: payload.role };
    next();
  } catch {
    next(new ApiError(401, "Invalid or expired access token"));
  }
}

/** Only lets the listed roles through — use after authMiddleware. */
export function requireRole(...roles: Role[]) {
  return (req: AuthedRequest, _res: Response, next: NextFunction): void => {
    if (!req.user || !roles.includes(req.user.role)) {
      next(new ApiError(403, "You do not have permission for this action"));
      return;
    }
    next();
  };
}
