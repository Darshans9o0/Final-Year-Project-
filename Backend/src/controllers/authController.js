const bcrypt = require("bcryptjs");
const User = require("../models/User");
const AppError = require("../utils/AppError");
const { validateRegistration, validateLogin } = require("../utils/validateAuth");
const { signToken } = require("../utils/jwt");

const SALT_ROUNDS = 10;

function toPublicUser(user) {
  return { id: user._id.toString(), email: user.email, name: user.name || null };
}

async function register(req, res, next) {
  try {
    const { email, password, name } = validateRegistration(req.body);

    const existing = await User.findOne({ email });
    if (existing) {
      throw new AppError("An account with this email already exists.", 409, "EMAIL_ALREADY_EXISTS");
    }

    const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);

    let user;
    try {
      user = await User.create({ email, passwordHash, name });
    } catch (err) {
      // Duplicate-key race (two registrations for the same email landing
      // at once) — the findOne check above can't fully prevent this, the
      // unique index is the real guarantee.
      if (err && err.code === 11000) {
        throw new AppError("An account with this email already exists.", 409, "EMAIL_ALREADY_EXISTS");
      }
      throw err;
    }

    const token = signToken({ id: user._id.toString(), email: user.email });
    res.status(201).json({ success: true, data: { token, user: toPublicUser(user) } });
  } catch (err) {
    next(err);
  }
}

async function login(req, res, next) {
  try {
    const { email, password } = validateLogin(req.body);

    const user = await User.findOne({ email }).select("+passwordHash");
    // Same generic message whether the email doesn't exist or the password
    // is wrong — don't let login responses reveal which emails are registered.
    if (!user) {
      throw new AppError("Invalid email or password.", 401, "INVALID_CREDENTIALS");
    }

    const matches = await bcrypt.compare(password, user.passwordHash);
    if (!matches) {
      throw new AppError("Invalid email or password.", 401, "INVALID_CREDENTIALS");
    }

    const token = signToken({ id: user._id.toString(), email: user.email });
    res.status(200).json({ success: true, data: { token, user: toPublicUser(user) } });
  } catch (err) {
    next(err);
  }
}

async function me(req, res, next) {
  try {
    const user = await User.findById(req.user.id);
    if (!user) {
      throw new AppError("User not found.", 404, "USER_NOT_FOUND");
    }
    res.status(200).json({ success: true, data: { user: toPublicUser(user) } });
  } catch (err) {
    next(err);
  }
}

module.exports = { register, login, me };
