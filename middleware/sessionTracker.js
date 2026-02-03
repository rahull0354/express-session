import { User } from "../models/user.model.js";
import { parseDeviceInfo } from "../utils/deviceParser.js";

export const trackSession = async (req, res, next) => {
  // Only track authenticated sessions
  if (!req.session?.isAuth || !req.session?.user?.id) {
    return next();
  }

  try {
    const userId = req.session.user.id;
    const currentSessionId = req.session.id;

    // Get user with active sessions
    const user = await User.findById(userId);
    if (!user) {
      return next();
    }

    // Initialize activeSessions if it doesn't exist
    if (!user.activeSessions) {
      user.activeSessions = [];
    }

    const now = new Date();

    // Clean expired sessions based on expiresAt
    user.activeSessions = user.activeSessions.filter(session => {
      if (!session.expiresAt) return true;
      return session.expiresAt > now;
    });

    // Check if current session exists in activeSessions
    const existingSessionIndex = user.activeSessions.findIndex(
      session => session.sessionId === currentSessionId
    );

    if (existingSessionIndex !== -1) {
      // Update lastSeen for existing session
      user.activeSessions[existingSessionIndex].lastSeen = now;
    } else {
      // This is a new session that wasn't tracked yet
      // Add it to activeSessions
      const userAgent = req.headers['user-agent'] || '';
      const ip = req.ip || req.connection.remoteAddress || 'Unknown';

      user.activeSessions.push({
        sessionId: currentSessionId,
        deviceInfo: parseDeviceInfo(userAgent),
        ip: ip,
        loginTime: now,
        lastSeen: now,
        expiresAt: req.session.cookie.expires
      });
    }

    // Save the updated user document
    await user.save();

    // Attach activeSessions to request for use in routes
    req.activeSessions = user.activeSessions;
  } catch (error) {
    console.error('Session tracking error:', error);
    // Don't block the request if tracking fails
  }

  next();
};
