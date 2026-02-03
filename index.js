import express from "express";
import session from "express-session";
import mongoose from "mongoose";
import connectMongoDBSession from "connect-mongodb-session";
import bcrypt from "bcryptjs";

// model routes
import { User } from "./models/user.model.js";
import { trackSession } from "./middleware/sessionTracker.js";

const app = express();
const port = 5000;
const MongoDBStore = connectMongoDBSession(session);

const connect = "mongodb://localhost:27017/session";
await mongoose.connect(connect).then((res) => {
  console.log("connected to mongodb");
});

const store = new MongoDBStore({
  uri: connect,
  collection: "mySession",
});

app.set("view engine", "ejs");
app.use(express.urlencoded({ extended: true }));

app.use(
  session({
    secret:
      "fd4b8167992079981fc34f1c45cb5bb3699b175671c4f33b92d00846760421301df0cf623bd8c0e38b6b03a1e67324836ce52fe18aef08bcb3f05931c6406059",
    resave: false,
    saveUninitialized: false,
    store: store,
    cookie: {
      maxAge: 1000 * 60 * 60 * 24 * 7 // 1 week
    }
  }),
);

// Apply session tracking middleware
app.use(trackSession);

const isAuth = (req, res, next) => {
    if(req.session.isAuth) {
        next()
    } else {
        res.redirect('/login')
    }
}

// Import device parser for login route
import { parseDeviceInfo } from "./utils/deviceParser.js";

app.get("/", (req, res) => {
  res.render("landing");
});

app.get("/register", (req, res) => {
  res.render("register");
});

app.get("/login", (req, res) => {
  res.render("login");
});

app.get("/dashboard", isAuth, async (req, res) => {
    // check user is authenticated
    if(!req.session.isAuth || !req.session.user) {
        return res.redirect("/login")
    }

    // Get user with active sessions
    const user = await User.findById(req.session.user.id);
    if (!user) {
        return res.redirect("/login");
    }

    // Initialize activeSessions if needed
    if (!user.activeSessions) {
        user.activeSessions = [];
    }

    // Clean expired sessions
    const now = new Date();
    user.activeSessions = user.activeSessions.filter(session => {
      if (!session.expiresAt) return true;
      return session.expiresAt > now;
    });
    await user.save();

  res.render("dashboard", {
    user: req.session.user,
    sessionId: req.session.id,
    activeSessions: user.activeSessions
  });
});

app.post("/register", async (req, res) => {
  const { username, email, password } = req.body;

  let user = await User.findOne({ email });
  if (user) {
    return res.redirect("/register");
  }

  //  password hashing
  const hashedPassword = await bcrypt.hash(password, 10);
  user = new User({
    username,
    email,
    password: hashedPassword,
  });
  await user.save();

  res.redirect("/login");
});

app.post("/login", async (req, res) => {
  const { email, password } = req.body;

  const user = await User.findOne({ email });
  if (!user) {
    return res.redirect("/login");
  }

  //   password check
  const passwordCheck = await bcrypt.compare(password, user.password);
  if (!passwordCheck) {
    return res.redirect("/login");
  }

  // Initialize activeSessions if it doesn't exist
  if (!user.activeSessions) {
    user.activeSessions = [];
  }

  // Clean expired sessions based on expiresAt
  const now = new Date();
  user.activeSessions = user.activeSessions.filter(session => {
    if (!session.expiresAt) return true;
    return session.expiresAt > now;
  });

  // Count active sessions
  const activeSessionCount = user.activeSessions.length;

  // Check if user has reached the session limit
  if (activeSessionCount >= 2) {
    // Store pending session data for confirmation
    req.session.pendingSession = {
      userId: user._id.toString(),
      userAgent: req.headers['user-agent'] || '',
      ip: req.ip || req.connection.remoteAddress || 'Unknown'
    };

    // Redirect to session management page
    return res.redirect("/manage-sessions");
  }

  // Create new session
  req.session.isAuth = true;
  req.session.user = {
    id: user._id.toString(),
    username: user.username,
    email: user.email
  };

  // Add session to activeSessions (will be tracked by middleware)
  const userAgent = req.headers['user-agent'] || '';
  const ip = req.ip || req.connection.remoteAddress || 'Unknown';

  user.activeSessions.push({
    sessionId: req.session.id,
    deviceInfo: parseDeviceInfo(userAgent),
    ip: ip,
    loginTime: now,
    lastSeen: now,
    expiresAt: req.session.cookie.expires
  });

  await user.save();

  return res.redirect("/dashboard");
});

// POST /api/existing-sessions - API endpoint to get existing sessions
app.post("/api/existing-sessions", async (req, res) => {
  const { userId } = req.body;

  if (!userId) {
    return res.json({ success: false, sessions: [] });
  }

  try {
    const user = await User.findById(userId);
    if (!user) {
      return res.json({ success: false, sessions: [] });
    }

    // Initialize activeSessions if needed
    if (!user.activeSessions) {
      user.activeSessions = [];
    }

    // Clean expired sessions
    const now = new Date();
    user.activeSessions = user.activeSessions.filter(session => {
      if (!session.expiresAt) return true;
      return session.expiresAt > now;
    });
    await user.save();

    res.json({ success: true, sessions: user.activeSessions });
  } catch (error) {
    console.error('Error fetching existing sessions:', error);
    res.json({ success: false, sessions: [] });
  }
});

// GET /manage-sessions - Display session management page
app.get("/manage-sessions", (req, res) => {
  if (!req.session.pendingSession) {
    return res.redirect("/login");
  }

  res.render("manage-sessions", {
    pendingSession: req.session.pendingSession
  });
});

// POST /confirm-session - Handle user's session management choice
app.post("/confirm-session", async (req, res) => {
  const { action, sessionToLogout } = req.body;

  if (!req.session.pendingSession) {
    return res.redirect("/login");
  }

  const pendingData = req.session.pendingSession;
  const userId = pendingData.userId;

  try {
    const user = await User.findById(userId);
    if (!user) {
      return res.redirect("/login");
    }

    // Initialize activeSessions if needed
    if (!user.activeSessions) {
      user.activeSessions = [];
    }

    if (action === "logout-current") {
      // Cancel the new login attempt
      delete req.session.pendingSession;
      return res.redirect("/login");
    } else if (action === "logout-all") {
      // Logout all existing sessions
      for (const session of user.activeSessions) {
        try {
          await store.destroy(session.sessionId);
        } catch (err) {
          console.error('Error destroying session:', err);
        }
      }
      user.activeSessions = [];
    } else if (action === "logout-specific" && sessionToLogout) {
      // Logout the specific selected session
      const sessionIndex = user.activeSessions.findIndex(
        s => s.sessionId === sessionToLogout
      );
      if (sessionIndex !== -1) {
        try {
          await store.destroy(user.activeSessions[sessionIndex].sessionId);
        } catch (err) {
          console.error('Error destroying session:', err);
        }
        user.activeSessions.splice(sessionIndex, 1);
      }
    }

    // Create the new session
    req.session.isAuth = true;
    req.session.user = {
      id: user._id.toString(),
      username: user.username,
      email: user.email
    };

    // Add new session to activeSessions
    const now = new Date();
    user.activeSessions.push({
      sessionId: req.session.id,
      deviceInfo: parseDeviceInfo(pendingData.userAgent),
      ip: pendingData.ip,
      loginTime: now,
      lastSeen: now,
      expiresAt: req.session.cookie.expires
    });

    await user.save();

    // Clear pending session data
    delete req.session.pendingSession;

    return res.redirect("/dashboard");
  } catch (error) {
    console.error('Error confirming session:', error);
    return res.redirect("/login");
  }
});

// GET /logout - Logout current session (for link clicks)
app.get("/logout", async (req, res) => {
  if (req.session?.user?.id) {
    try {
      const user = await User.findById(req.session.user.id);
      if (user && user.activeSessions) {
        // Remove current session from activeSessions
        user.activeSessions = user.activeSessions.filter(
          session => session.sessionId !== req.session.id
        );
        await user.save();
      }
    } catch (error) {
      console.error('Error updating active sessions on logout:', error);
    }
  }

  req.session.destroy((err) => {
    if (err) {
      console.error('Error destroying session:', err);
      return res.redirect("/dashboard");
    }
    res.clearCookie("connect.sid");
    res.redirect("/login");
  });
});

// POST /logout - Logout current session (for form submissions)
app.post("/logout", async (req, res) => {
  if (req.session?.user?.id) {
    try {
      const user = await User.findById(req.session.user.id);
      if (user && user.activeSessions) {
        // Remove current session from activeSessions
        user.activeSessions = user.activeSessions.filter(
          session => session.sessionId !== req.session.id
        );
        await user.save();
      }
    } catch (error) {
      console.error('Error updating active sessions on logout:', error);
    }
  }

  req.session.destroy((err) => {
    if (err) {
      console.error('Error destroying session:', err);
      return res.redirect("/dashboard");
    }
    res.clearCookie("connect.sid");
    res.redirect("/login");
  });
});

// POST /logout-session/:sessionId - Logout a specific session from dashboard
app.post("/logout-session/:sessionId", async (req, res) => {
  const sessionIdToLogout = req.params.sessionId;

  if (!req.session?.user?.id) {
    return res.json({ success: false, message: "Not authenticated" });
  }

  try {
    const user = await User.findById(req.session.user.id);
    if (!user) {
      return res.json({ success: false, message: "User not found" });
    }

    // Find and remove the session
    const sessionIndex = user.activeSessions.findIndex(
      s => s.sessionId === sessionIdToLogout
    );

    if (sessionIndex !== -1) {
      const sessionToLogout = user.activeSessions[sessionIndex];

      // Don't allow logging out current session via this endpoint
      if (sessionToLogout.sessionId === req.session.id) {
        return res.json({ success: false, message: "Cannot logout current session" });
      }

      // Destroy the session from store
      try {
        await store.destroy(sessionToLogout.sessionId);
      } catch (err) {
        console.error('Error destroying session:', err);
      }

      // Remove from activeSessions
      user.activeSessions.splice(sessionIndex, 1);
      await user.save();

      return res.json({
        success: true,
        message: "Session logged out successfully",
        activeSessionCount: user.activeSessions.length
      });
    }

    return res.json({ success: false, message: "Session not found" });
  } catch (error) {
    console.error('Error logging out session:', error);
    return res.json({ success: false, message: "Server error" });
  }
});

// POST /logout-all-sessions - Logout all other sessions except current
app.post("/logout-all-sessions", async (req, res) => {
  if (!req.session?.user?.id) {
    return res.json({ success: false, message: "Not authenticated" });
  }

  try {
    const user = await User.findById(req.session.user.id);
    if (!user) {
      return res.json({ success: false, message: "User not found" });
    }

    // Destroy all sessions except current
    for (const session of user.activeSessions) {
      if (session.sessionId !== req.session.id) {
        try {
          await store.destroy(session.sessionId);
        } catch (err) {
          console.error('Error destroying session:', err);
        }
      }
    }

    // Keep only current session in activeSessions
    user.activeSessions = user.activeSessions.filter(
      session => session.sessionId === req.session.id
    );
    await user.save();

    return res.json({
      success: true,
      message: "All other sessions logged out successfully",
      activeSessionCount: user.activeSessions.length
    });
  } catch (error) {
    console.error('Error logging out all sessions:', error);
    return res.json({ success: false, message: "Server error" });
  }
});

app.listen(port, () => {
  console.log(`Server started on http://localhost:${port}`);
});
