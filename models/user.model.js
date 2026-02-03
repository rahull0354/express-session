import mongoose from "mongoose";

export const userSchema = new mongoose.Schema(
  {
    username: {
      type: String,
      required: [true, "Username is required"],
      trim: true,
      unique: true,
    },
    email: {
      type: String,
      required: [true, "Email is required"],
      trim: true,
      lowercase: true,
      unique: true,
    },
    password: {
      type: String,
      required: [true, "Password is required"],
    },
    activeSessions: {
      type: [
        {
          sessionId: {
            type: String,
            required: true,
          },
          deviceInfo: {
            browser: String,
            os: String,
            device: String,
            browserVersion: String,
          },
          ip: String,
          loginTime: Date,
          lastSeen: Date,
          expiresAt: Date,
        },
      ],
      default: [],
    },
  },
  { timestamps: true },
);

export const User = mongoose.model("User", userSchema);
