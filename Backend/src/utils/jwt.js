const jwt = require("jsonwebtoken");
const config = require("../config");

function signToken({ id, email }) {
  return jwt.sign({ sub: id, email }, config.jwt.secret, { expiresIn: config.jwt.expiresIn });
}

/** Throws (jsonwebtoken's own errors) on invalid/expired tokens — callers decide how to handle that. */
function verifyToken(token) {
  return jwt.verify(token, config.jwt.secret);
}

module.exports = { signToken, verifyToken };
