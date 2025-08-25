// server.js
require("dotenv").config();

const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

// =========================
// Env helpers (fail fast)
// =========================
const NODE_ENV = process.env.NODE_ENV || "development";

function requireOneOf(...names) {
  // at least one of the provided envs must be set
  const found = names.some(
    (n) => process.env[n] && process.env[n].trim() !== ""
  );
  if (!found) {
    throw new Error(
      `Missing required environment variable: one of [${names.join(", ")}]`
    );
  }
}

function requireEnv(name) {
  if (!process.env[name] || process.env[name].trim() === "") {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return process.env[name];
}

requireOneOf("MONGO_URI", "MONGO_USER"); // URI or parts
requireEnv("JWT_SECRET");

// =========================
// Build a safe Mongo URI
// =========================
function buildMongoUri() {
  if (process.env.MONGO_URI && process.env.MONGO_URI.trim() !== "") {
    return process.env.MONGO_URI.trim();
  }
  // Build from parts (recommended; password will be URL-encoded)
  const user = encodeURIComponent(process.env.MONGO_USER);
  const pass = encodeURIComponent(process.env.MONGO_PASS || "");
  const host = process.env.MONGO_HOST; // e.g., cluster0.etz7q.mongodb.net
  const db = process.env.MONGO_DB || "test"; // e.g., studyLab
  if (!host) throw new Error("MONGO_HOST is required when not using MONGO_URI");
  return `mongodb+srv://${user}:${pass}@${host}/${db}?retryWrites=true&w=majority`;
}

const MONGO_URI = buildMongoUri();

// =========================
// Express app & CORS
// =========================
const app = express();

const allowedOrigins = [
  "https://e-learning-client-ebon.vercel.app",
  "http://localhost:3000",
];
const ALLOW_ALL_ORIGINS = process.env.ALLOW_ALL_ORIGINS === "true";

app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (ALLOW_ALL_ORIGINS) {
    res.header("Access-Control-Allow-Origin", "*");
  } else if (origin && allowedOrigins.includes(origin)) {
    res.header("Access-Control-Allow-Origin", origin);
    res.header("Vary", "Origin");
  }
  res.header("Access-Control-Allow-Credentials", "true");
  res.header(
    "Access-Control-Allow-Headers",
    "Origin, X-Requested-With, Content-Type, Accept, Authorization"
  );
  res.header(
    "Access-Control-Allow-Methods",
    "GET,POST,PUT,PATCH,DELETE,OPTIONS"
  );
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

app.use(express.json({ limit: "1mb" }));

// =========================
/** Mongo connection (reused) */
// =========================
mongoose.set("strictQuery", true);

let isConnected = 0;

mongoose.connection.on("connected", () => {
  isConnected = 1;
  console.log("✅ MongoDB connected");
});
mongoose.connection.on("error", (err) => {
  isConnected = 0;
  console.error("❌ MongoDB error:", err?.message || err);
});
mongoose.connection.on("disconnected", () => {
  isConnected = 0;
  console.warn("⚠️  MongoDB disconnected");
});

async function connectDB() {
  if (isConnected === 1) return;
  try {
    await mongoose.connect(MONGO_URI, {
      serverSelectionTimeoutMS: 10000, // clearer/faster fail on DNS/network
    });
  } catch (err) {
    // Re-throw with concise info (no secrets)
    const name = err?.name || "MongoError";
    const code = err?.code || err?.codeName || "";
    const msg = err?.message || String(err);
    const authHint =
      msg.toLowerCase().includes("auth") ||
      msg.toLowerCase().includes("bad auth") ||
      code === 18
        ? " (Check username/password, URL-encode password, or user DB permissions)"
        : "";
    throw new Error(`${name}${code ? ` [${code}]` : ""}: ${msg}${authHint}`);
  }
}

// =========================
// User model
// =========================
const userSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true },
    email: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
      trim: true,
    },
    password: { type: String, required: true },
    studentId: String,
    phone: String,
    department: String,
    semester: String,
    section: String,
    favSubject: String,
    profilePic: String, // URL
  },
  { timestamps: true }
);

// Hash password
userSchema.pre("save", async function (next) {
  if (!this.isModified("password")) return next();
  const salt = await bcrypt.genSalt(10);
  this.password = await bcrypt.hash(this.password, salt);
  next();
});

const User = mongoose.model("User", userSchema);

// =========================
// Auth helpers
// =========================
function signToken(userId) {
  return jwt.sign({ id: userId }, process.env.JWT_SECRET, { expiresIn: "1h" });
}

function authGuard(req, res, next) {
  const header = req.header("Authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : header;
  if (!token) return res.status(401).json({ message: "Access denied" });
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    req.user = payload;
    next();
  } catch {
    return res.status(401).json({ message: "Invalid or expired token" });
  }
}

// =========================
// Routes
// =========================
app.get("/", (_req, res) => {
  res.send("Welcome to the Study Lab API! Server is running...");
});

app.get("/health", async (_req, res) => {
  try {
    await connectDB();
    return res.status(200).json({
      status: "ok",
      db: mongoose.connection.readyState === 1 ? "connected" : "disconnected",
      time: new Date().toISOString(),
    });
  } catch (e) {
    return res.status(500).json({
      status: "error",
      error: NODE_ENV === "production" ? "db_connect_failed" : e.message,
    });
  }
});

// Safe env visibility (no secrets)
app.get("/debug/env", (_req, res) => {
  res.json({
    NODE_ENV,
    HAS_MONGO_URI:
      !!process.env.MONGO_URI ||
      (!!process.env.MONGO_USER && !!process.env.MONGO_HOST),
    HAS_JWT_SECRET: !!process.env.JWT_SECRET,
    USING_URI_PARTS: !process.env.MONGO_URI,
  });
});

// Signup
app.post("/api/auth/signup", async (req, res, next) => {
  try {
    await connectDB();

    const { name, email, password } = req.body || {};
    if (!name || !email || !password) {
      return res
        .status(400)
        .json({ message: "Name, email and password are required" });
    }

    const existing = await User.findOne({ email });
    if (existing)
      return res.status(400).json({ message: "User already exists" });

    const user = new User({ name, email, password });
    await user.save();

    const token = signToken(user._id);
    return res.status(201).json({
      token,
      user: { id: user._id, name: user.name, email: user.email },
    });
  } catch (err) {
    if (err && err.code === 11000) {
      return res.status(400).json({ message: "User already exists" });
    }
    next(err);
  }
});

// Login
app.post("/api/auth/login", async (req, res, next) => {
  try {
    await connectDB();

    const { email, password } = req.body || {};
    if (!email || !password) {
      return res
        .status(400)
        .json({ message: "Email and password are required" });
    }

    const user = await User.findOne({ email }).select("+password");
    if (!user) return res.status(404).json({ message: "User not found" });

    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(400).json({ message: "Invalid credentials" });

    const token = signToken(user._id);
    return res.status(200).json({
      token,
      user: { id: user._id, name: user.name, email: user.email },
    });
  } catch (err) {
    next(err);
  }
});

// Protected demo
app.get("/api/protected", authGuard, (_req, res) => {
  res.status(200).json({ message: "You are authorized to access this route!" });
});

// Get profile
app.get("/api/profile", authGuard, async (req, res, next) => {
  try {
    await connectDB();
    const user = await User.findById(req.user.id).select("-password");
    if (!user) return res.status(404).json({ message: "User not found" });
    res.status(200).json(user);
  } catch (err) {
    next(err);
  }
});

// Update profile
app.post("/api/profile/update", authGuard, async (req, res, next) => {
  try {
    await connectDB();
    const updates = req.body || {};
    const user = await User.findByIdAndUpdate(
      req.user.id,
      { $set: updates },
      { new: true }
    ).select("-password");
    if (!user) return res.status(404).json({ message: "User not found" });
    res.status(200).json(user);
  } catch (err) {
    next(err);
  }
});

// =========================
// Global error handler
// =========================
app.use((err, _req, res, _next) => {
  console.error("❌ Server error:", err);
  const message =
    NODE_ENV === "production"
      ? "Internal server error"
      : (err && err.message) || "Internal server error";
  res.status(500).json({ message });
});

// =========================
// Start server
// =========================
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`API listening on http://localhost:${PORT}`);
});

module.exports = app;
