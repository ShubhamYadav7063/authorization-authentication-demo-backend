const express = require('express');
const { authenticateToken, authorize } = require('../middleware/auth');

const router = express.Router();

/**
 * GET /admin
 * Admin Dashboard endpoint - only accessible by Admin users
 * This endpoint returns admin-level sensitive data
 */
router.get('/admin', authenticateToken, authorize(['Admin']), (req, res) => {
  try {
    res.json({
      message: 'Admin Dashboard - Restricted Access',
      accessLevel: 'Admin Only',
      user: {
        id: req.user.id,
        name: req.user.name,
        role: req.user.role,
        email: req.user.email
      },
      dataType: 'Sensitive admin data (system configuration, user management, reports)',
      accessibleTo: ['Admin']
    });
  } catch (error) {
    console.error('[v0] Error:', error.message);
    res.status(500).json({ error: 'Server error' });
  }
});

/**
 * GET /manager
 * Manager Dashboard endpoint - accessible by Admin and Manager users
 * This endpoint returns manager-level data
 */
router.get('/manager', authenticateToken, authorize(['Admin', 'Manager']), (req, res) => {
  try {
    res.json({
      message: 'Manager Dashboard - Elevated Access',
      accessLevel: 'Manager and Admin',
      user: {
        id: req.user.id,
        name: req.user.name,
        role: req.user.role,
        email: req.user.email
      },
      dataType: 'Manager-level data (team reports, performance metrics, team management)',
      accessibleTo: ['Admin', 'Manager']
    });
  } catch (error) {
    console.error('[v0] Error:', error.message);
    res.status(500).json({ error: 'Server error' });
  }
});

/**
 * GET /employee
 * Employee Dashboard endpoint - accessible by all roles (Admin, Manager, Employee)
 * This endpoint returns basic employee-level data
 */
router.get('/employee', authenticateToken, authorize(['Admin', 'Manager', 'Employee']), (req, res) => {
  try {
    res.json({
      message: 'Employee Dashboard - Basic Access',
      accessLevel: 'All Roles',
      user: {
        id: req.user.id,
        name: req.user.name,
        role: req.user.role,
        email: req.user.email
      },
      dataType: 'Basic employee data (tasks, schedules, personal information)',
      accessibleTo: ['Admin', 'Manager', 'Employee'],
      note: 'This is basic data accessible to all authenticated users regardless of role'
    });
  } catch (error) {
    console.error('[v0] Error:', error.message);
    res.status(500).json({ error: 'Server error' });
  }
});

module.exports = router;
