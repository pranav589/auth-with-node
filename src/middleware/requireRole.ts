import { NextFunction, Request, Response } from "express";

export function requireRole(role: "user" | "admin") {
  return (req: Request, res: Response, next: NextFunction) => {
    const authReq = req as any;
    const authUser = authReq.user;

    if (!authUser) {
      return res.status(401).json({ message: "User is not authenticated" });
    }

    if (authUser.role !== role) {
      return res
        .status(403)
        .json({ message: "User is not authorized to access this." });
    }
    next();
  };
}
