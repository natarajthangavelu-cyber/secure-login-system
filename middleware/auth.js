// Blocks access to a route unless the user has a valid, fully-authenticated session.
function requireAuth(req, res, next) {
  if (req.session && req.session.userId && req.session.fullyAuthenticated) {
    return next();
  }
  return res.redirect('/login');
}

// Used mid-2FA: user has passed password check but not yet the OTP step.
function requirePartialAuth(req, res, next) {
  if (req.session && req.session.pendingUserId) {
    return next();
  }
  return res.redirect('/login');
}

module.exports = { requireAuth, requirePartialAuth };
