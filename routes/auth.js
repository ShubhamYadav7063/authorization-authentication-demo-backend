const express = require('express');
const { findByEmail, registerUser, verifyPassword, getUserWithoutPassword } = require('../utils/users');
const { authenticateToken, generateToken } = require('../middleware/auth');

const router = express.Router();

/**
 * POST /register
 * Create a new user account
 * Body: { name, email, password, role }
 */
router.post('/register', async (req, res) => {
  try {
    const { name, email, password, role } = req.body;

    // Register user (validation is done in registerUser function)
    const newUser = await registerUser(name, email, password, role);

    res.status(201).json({
      message: 'User registered successfully',
      user: newUser
    });
  } catch (error) {
    console.error('[v0] Registration error:', error.message);
    res.status(400).json({ error: error.message });
  }
});

/**
 * POST /login
 * Authenticate user and return JWT token
 * Body: { email, password }
 */
router.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    // Find user by email
    const user = findByEmail(email);

    if (!user) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Verify password
    const passwordMatch = await verifyPassword(password, user.password);

    if (!passwordMatch) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Generate JWT token
    const token = generateToken(user);

    // Return token and user info (exclude password)
    res.json({
      token,
      user: getUserWithoutPassword(user)
    });
  } catch (error) {
    console.error('[v0] Login error:', error.message);
    res.status(500).json({ error: 'Server error' });
  }
});

/**
 * POST /logout
 * Logout user (frontend handles token removal)
 */
router.post('/logout', authenticateToken, (req, res) => {
  try {
    // Token invalidation is typically handled on frontend by removing the token
    res.json({ message: 'Logged out successfully' });
  } catch (error) {
    console.error('[v0] Logout error:', error.message);
    res.status(500).json({ error: 'Server error' });
  }
});

/**
 * GET /me
 * Get current authenticated user info
 * Requires: Authorization header with Bearer token
 */
router.get('/me', authenticateToken, (req, res) => {
  try {
    res.json({
      user: req.user
    });
  } catch (error) {
    console.error('[v0] Error getting user:', error.message);
    res.status(500).json({ error: 'Server error' });
  }
});

module.exports = router;
