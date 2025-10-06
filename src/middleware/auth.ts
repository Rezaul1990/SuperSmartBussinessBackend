import { Request, Response, NextFunction } from 'express';
import { verifyAccessToken, verifyRefreshToken, generateAccessToken, setAuthCookies, JWTPayload } from '../utils/jwt';

export interface AuthRequest extends Request {
  user?: JWTPayload;
}

export const authenticate = async (
  req: AuthRequest,
  res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    const accessToken = req.cookies.accessToken;
    const refreshToken = req.cookies.refreshToken;

    if (!accessToken && !refreshToken) {
      res.status(401).json({ message: 'Authentication required' });
      return;
    }

    // Try to verify access token
    try {
      const payload = verifyAccessToken(accessToken);
      req.user = payload;
      return next();
    } catch (error) {
      // Access token expired, try refresh token
      if (!refreshToken) {
        res.status(401).json({ message: 'Authentication required' });
        return;
      }

      try {
        const payload = verifyRefreshToken(refreshToken);

        // Generate new access token
        const newAccessToken = generateAccessToken({
          userId: payload.userId,
          email: payload.email,
          role: payload.role,
        });

        // Set new access token cookie
        res.cookie('accessToken', newAccessToken, {
          httpOnly: true,
          secure: process.env.NODE_ENV === 'production',
          sameSite: 'lax',
          maxAge: 15 * 60 * 1000,
        });

        req.user = payload;
        return next();
      } catch (refreshError) {
        res.status(401).json({ message: 'Invalid or expired session' });
        return;
      }
    }
  } catch (error) {
    res.status(500).json({ message: 'Authentication error' });
  }
};

export const requireRole = (roles: string | string[]) => {
  return (req: AuthRequest, res: Response, next: NextFunction): void => {
    const user = req.user;
    const allowed = Array.isArray(roles) ? roles : [roles];

    if (!user || !allowed.includes(user.role)) {
      res.status(403).json({ message: 'Forbidden: Insufficient permissions' });
      return;
    }

    next();
  };
};
