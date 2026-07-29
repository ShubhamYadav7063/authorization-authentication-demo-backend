const fs = require('fs');
const path = require('path');
const bcrypt = require('bcrypt');

// Path to users.json
const usersFilePath = path.join(__dirname, '../data/users.json');

/**
 * Load all users from JSON file
 */
function loadUsers() {
  try {
    if (!fs.existsSync(usersFilePath)) {
      console.log('[v0] users.json not found, creating...');
      return [];
    }
    const data = fs.readFileSync(usersFilePath, 'utf8');
    return JSON.parse(data);
  } catch (error) {
    console.error('[v0] Error loading users:', error.message);
    return [];
  }
}

/**
 * Save all users to JSON file
 */
function saveUsers(users) {
  try {
    // Ensure data directory exists
    const dataDir = path.dirname(usersFilePath);
    if (!fs.existsSync(dataDir)) {
      fs.mkdirSync(dataDir, { recursive: true });
    }
    fs.writeFileSync(usersFilePath, JSON.stringify(users, null, 2), 'utf8');
  } catch (error) {
    console.error('[v0] Error saving users:', error.message);
    throw error;
  }
}

/**
 * Initialize users.json with empty array if it doesn't exist
 */
function initializeUsers() {
  try {
    const users = loadUsers();
    
    // If users.json doesn't exist, create it with empty array
    if (users.length === 0 && !fs.existsSync(usersFilePath)) {
      saveUsers([]);
      console.log('[v0] users.json initialized with empty array');
    }
  } catch (error) {
    console.error('[v0] Error initializing users:', error.message);
  }
}

/**
 * Find user by email
 */
function findByEmail(email) {
  const users = loadUsers();
  return users.find(u => u.email === email);
}

/**
 * Find user by id
 */
function findById(id) {
  const users = loadUsers();
  return users.find(u => u.id === id);
}

/**
 * Get user without password
 */
function getUserWithoutPassword(user) {
  if (!user) return null;
  const { password, ...userWithoutPassword } = user;
  return userWithoutPassword;
}

/**
 * Get next available user ID
 */
function getNextId() {
  const users = loadUsers();
  if (users.length === 0) return 1;
  return Math.max(...users.map(u => u.id)) + 1;
}

/**
 * Create a new user during registration
 * @param {string} name - User name
 * @param {string} email - User email
 * @param {string} password - Plain text password (will be hashed)
 * @param {string} role - User role (Admin, Manager, Employee)
 */
async function registerUser(name, email, password, role) {
  // Validate input
  if (!name || !email || !password || !role) {
    throw new Error('All fields are required');
  }

  // Check if email already exists
  if (findByEmail(email)) {
    throw new Error('Email already registered');
  }

  // Validate email format
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(email)) {
    throw new Error('Invalid email format');
  }

  // Validate password strength (at least 6 characters)
  if (password.length < 6) {
    throw new Error('Password must be at least 6 characters long');
  }

  // Validate role
  const validRoles = ['Admin', 'Manager', 'Employee'];
  if (!validRoles.includes(role)) {
    throw new Error('Invalid role. Must be Admin, Manager, or Employee');
  }

  // Hash password
  const hashedPassword = await bcrypt.hash(password, 10);

  // Create user object
  const newUser = {
    id: getNextId(),
    name,
    email,
    password: hashedPassword,
    role
  };

  // Add user to file
  const users = loadUsers();
  users.push(newUser);
  saveUsers(users);

  // Return user without password
  return getUserWithoutPassword(newUser);
}

/**
 * Verify password
 * @param {string} plainPassword - Plain text password from login
 * @param {string} hashedPassword - Hashed password from database
 */
async function verifyPassword(plainPassword, hashedPassword) {
  return await bcrypt.compare(plainPassword, hashedPassword);
}

// Initialize users.json on module load
initializeUsers();

module.exports = {
  loadUsers,
  saveUsers,
  initializeUsers,
  findByEmail,
  findById,
  getUserWithoutPassword,
  registerUser,
  verifyPassword
};
