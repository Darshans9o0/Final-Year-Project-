const jwt = require("jsonwebtoken");
const config = require("../config");

function signToken({ id, email }) {
  return jwt.sign({ sub: id, email }, config.jwt.secret, { expiresIn: config.jwt.expiresIn });
}

function verifyToken(token) {
  return jwt.verify(token, config.jwt.secret);
}

module.exports = { signToken, verifyToken };
