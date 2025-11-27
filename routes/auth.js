const express = require('express');
const router = express.Router();
const { check, validationResult } = require('express-validator');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const User = require('../models/User');
const Branch = require('../models/Branch');
const Department = require('../models/department');
const { auth } = require('../middleware/auth');
const rateLimit = require('express-rate-limit');

const refreshTokenLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 دقيقة
  max: 10,
  message: 'طلبات تجديد التوكن كثيرة جدًا، حاول مرة أخرى لاحقًا.',
});

const getPermissions = (role) => {
  switch (role) {
    case 'admin':
      return ['manage_users', 'manage_branches', 'manage_products', 'view_reports', 'manage_orders'];
    case 'production':
      return ['manage_orders', 'view_reports'];
    case 'branch':
      return ['create_orders', 'view_branch_orders', 'manage_inventory'];
    case 'chef':
      return ['update_order_items', 'view_assigned_orders'];
    default:
      return [];
  }
};

const generateAccessToken = (user) => {
  return jwt.sign(
    { 
      id: user._id, 
      username: user.username, 
      role: user.role, 
      branchId: user.branch, 
      departmentId: user.department 
    },
    process.env.JWT_ACCESS_SECRET,
    { expiresIn: process.env.JWT_ACCESS_EXPIRE || '7d' }
  );
};

const generateRefreshToken = (user) => {
  return jwt.sign(
    { id: user._id, username: user.username, role: user.role },
    process.env.JWT_REFRESH_SECRET,
    { expiresIn: '7d' }
  );
};

// ==================== LOGIN ====================
router.post(
  '/login',
  [
    check('username', 'اسم المستخدم مطلوب').not().isEmpty(),
    check('password', 'كلمة المرور مطلوبة').not().isEmpty(),
  ],
  async (req, res) => {
    try {
      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return res.status(400).json({ success: false, errors: errors.array(), message: 'بيانات الإدخال غير صالحة' });
      }

      const { username, password } = req.body;

      const user = await User.findOne({ 
        username: { $regex: `^${username}$`, $options: 'i' } 
      })
        .select('+password')
        .populate('branch', 'name nameEn code address city phone')
        .populate('department', 'name nameEn code description');

      if (!user) {
        return res.status(401).json({ success: false, message: 'اسم المستخدم أو كلمة المرور غير صحيحة' });
      }

      const isMatch = await bcrypt.compare(password, user.password);
      if (!isMatch) {
        return res.status(401).json({ success: false, message: 'اسم المستخدم أو كلمة المرور غير صحيحة' });
      }

      const accessToken = generateAccessToken(user);
      const refreshToken = generateRefreshToken(user);

      user.lastLogin = new Date();
      await user.save();

      const userData = {
        id: user._id.toString(),
        username: user.username,
        role: user.role,
        name: user.name || '',
        nameEn: user.nameEn || '',
        email: user.email || '',
        phone: user.phone || '',
        isActive: user.isActive,
        lastLogin: user.lastLogin?.toISOString(),
        createdAt: user.createdAt.toISOString(),
        updatedAt: user.updatedAt.toISOString(),
        branchId: user.branch ? user.branch._id.toString() : undefined,
        chefDepartment: user.department ? user.department._id.toString() : undefined,
        branch: user.branch ? {
          id: user.branch._id.toString(),
          name: user.branch.name,
          nameEn: user.branch.nameEn || '',
          code: user.branch.code || '',
          address: user.branch.address || '',
          city: user.branch.city || '',
          phone: user.branch.phone || '',
        } : undefined,
        department: user.department ? {
          id: user.department._id.toString(),
          name: user.department.name,
          nameEn: user.department.nameEn || '',
          code: user.department.code || '',
          description: user.department.description || '',
        } : undefined,
        permissions: getPermissions(user.role),
      };

      res.json({ 
        success: true, 
        token: accessToken, 
        refreshToken, 
        user: userData 
      });

    } catch (error) {
      console.error(`خطأ في تسجيل الدخول ${new Date().toISOString()}:`, error);
      res.status(500).json({ success: false, message: 'حدث خطأ في الخادم' });
    }
  }
);

// ==================== REFRESH TOKEN ====================
router.post('/refresh-token', refreshTokenLimiter, async (req, res) => {
  const refreshToken = req.body.refreshToken || req.header('Authorization')?.replace('Bearer ', '');
  if (!refreshToken) {
    return res.status(401).json({ success: false, message: 'الـ Refresh Token مطلوب' });
  }

  try {
    const decoded = jwt.verify(refreshToken, process.env.JWT_REFRESH_SECRET);
    const user = await User.findById(decoded.id)
      .populate('branch', 'name nameEn code address city phone')
      .populate('department', 'name nameEn code description');

    if (!user) {
      return res.status(401).json({ success: false, message: 'المستخدم غير موجود' });
    }

    const newAccessToken = generateAccessToken(user);
    const newRefreshToken = generateRefreshToken(user);

    const userData = {
      id: user._id.toString(),
      username: user.username,
      role: user.role,
      name: user.name || '',
      nameEn: user.nameEn || '',
      email: user.email || '',
      phone: user.phone || '',
      isActive: user.isActive,
      lastLogin: user.lastLogin?.toISOString(),
      createdAt: user.createdAt.toISOString(),
      updatedAt: user.updatedAt.toISOString(),
      branchId: user.branch ? user.branch._id.toString() : undefined,
      chefDepartment: user.department ? user.department._id.toString() : undefined,
      branch: user.branch ? {
        id: user.branch._id.toString(),
        name: user.branch.name,
        nameEn: user.branch.nameEn || '',
        code: user.branch.code || '',
        address: user.branch.address || '',
        city: user.branch.city || '',
        phone: user.branch.phone || '',
      } : undefined,
      department: user.department ? {
        id: user.department._id.toString(),
        name: user.department.name,
        nameEn: user.department.nameEn || '',
        code: user.department.code || '',
        description: user.department.description || '',
      } : undefined,
      permissions: getPermissions(user.role),
    };

    res.json({ 
      success: true, 
      token: newAccessToken, 
      refreshToken: newRefreshToken, 
      user: userData 
    });

  } catch (err) {
    console.error(`خطأ في تجديد التوكن ${new Date().toISOString()}:`, err.message);
    res.status(401).json({ success: false, message: 'الـ Refresh Token غير صالح أو منتهي الصلاحية' });
  }
});

// ==================== PROFILE ====================
router.get('/profile', auth, async (req, res) => {
  try {
    const user = await User.findById(req.user.id)
      .select('-password')
      .populate('branch', 'name nameEn code address city phone')
      .populate('department', 'name nameEn code description');

    if (!user) {
      return res.status(404).json({ success: false, message: 'المستخدم غير موجود' });
    }

    const userData = {
      id: user._id.toString(),
      username: user.username,
      role: user.role,
      name: user.name || '',
      nameEn: user.nameEn || '',
      email: user.email || '',
      phone: user.phone || '',
      isActive: user.isActive,
      lastLogin: user.lastLogin?.toISOString(),
      createdAt: user.createdAt.toISOString(),
      updatedAt: user.updatedAt.toISOString(),
      branchId: user.branch ? user.branch._id.toString() : undefined,
      chefDepartment: user.department ? user.department._id.toString() : undefined,
      branch: user.branch ? {
        id: user.branch._id.toString(),
        name: user.branch.name,
        nameEn: user.branch.nameEn || '',
        code: user.branch.code || '',
        address: user.branch.address || '',
        city: user.branch.city || '',
        phone: user.branch.phone || '',
      } : undefined,
      department: user.department ? {
        id: user.department._id.toString(),
        name: user.department.name,
        nameEn: user.department.nameEn || '',
        code: user.department.code || '',
        description: user.department.description || '',
      } : undefined,
      permissions: getPermissions(user.role),
    };

    res.json({ success: true, user: userData });
  } catch (error) {
    console.error(`خطأ في جلب الملف الشخصي ${new Date().toISOString()}:`, error);
    res.status(500).json({ success: false, message: 'حدث خطأ في الخادم' });
  }
});

// ==================== UPDATE PROFILE ====================
router.put(
  '/update-profile',
  [
    auth,
    check('name').optional().not().isEmpty(),
    check('email').optional().isEmail(),
    check('phone').optional().isMobilePhone('any'),
    check('password').optional().isLength({ min: 6 }),
  ],
  async (req, res) => {
    try {
      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return res.status(400).json({ success: false, errors: errors.array(), message: 'بيانات الإدخال غير صالحة' });
      }

      const { name, nameEn, email, phone, password } = req.body;

      const updateData = {};
      if (name) updateData.name = name.trim();
      if (nameEn) updateData.nameEn = nameEn.trim();
      if (email) updateData.email = email.trim().toLowerCase();
      if (phone) updateData.phone = phone.trim();
      if (password) {
        updateData.password = await bcrypt.hash(password, 10);
      }

      const user = await User.findByIdAndUpdate(
        req.user.id, 
        { $set: updateData }, 
        { new: true }
      )
        .select('-password')
        .populate('branch', 'name nameEn code address city phone')
        .populate('department', 'name nameEn code description');

      if (!user) {
        return res.status(404).json({ success: false, message: 'المستخدم غير موجود' });
      }

      const userData = {
        id: user._id.toString(),
        username: user.username,
        role: user.role,
        name: user.name || '',
        nameEn: user.nameEn || '',
        email: user.email || '',
        phone: user.phone || '',
        isActive: user.isActive,
        lastLogin: user.lastLogin?.toISOString(),
        createdAt: user.createdAt.toISOString(),
        updatedAt: user.updatedAt.toISOString(),
        branchId: user.branch ? user.branch._id.toString() : undefined,
        chefDepartment: user.department ? user.department._id.toString() : undefined,
        branch: user.branch ? {
          id: user.branch._id.toString(),
          name: user.branch.name,
          nameEn: user.branch.nameEn || '',
          code: user.branch.code || '',
          address: user.branch.address || '',
          city: user.branch.city || '',
          phone: user.branch.phone || '',
        } : undefined,
        department: user.department ? {
          id: user.department._id.toString(),
          name: user.department.name,
          nameEn: user.department.nameEn || '',
          code: user.department.code || '',
          description: user.department.description || '',
        } : undefined,
        permissions: getPermissions(user.role),
      };

      res.json({ success: true, user: userData });
    } catch (error) {
      console.error(`خطأ في تحديث الملف الشخصي ${new Date().toISOString()}:`, error);
      res.status(500).json({ success: false, message: 'حدث خطأ في الخادم' });
    }
  }
);

// ==================== REGISTER ====================
router.post(
  '/register',
  [
    check('username', 'اسم المستخدم مطلوب').not().isEmpty(),
    check('password', 'كلمة المرور مطلوبة').isLength({ min: 6 }),
    check('name', 'الاسم مطلوب').not().isEmpty(),
    check('role', 'الدور مطلوب').isIn(['admin', 'branch', 'chef', 'production']),
    check('email').optional().isEmail(),
    check('phone').optional().isMobilePhone('any'),
  ],
  async (req, res) => {
    try {
      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return res.status(400).json({ success: false, errors: errors.array(), message: 'بيانات الإدخال غير صالحة' });
      }

      const { username, password, name, role, email, phone, branch, department } = req.body;

      const existingUser = await User.findOne({ 
        $or: [{ username }, { email: email || 'no-email' }] 
      });
      if (existingUser) {
        return res.status(400).json({ success: false, message: 'اسم المستخدم أو البريد الإلكتروني موجود بالفعل' });
      }

      const hashedPassword = await bcrypt.hash(password, 10);

      const user = new User({
        username,
        password: hashedPassword,
        name,
        role,
        email: email || undefined,
        phone: phone || undefined,
        branch: (role === 'branch' && branch) ? branch : undefined,
        department: (role === 'chef' && department) ? department : undefined,
      });

      await user.save();

      const accessToken = generateAccessToken(user);
      const refreshToken = generateRefreshToken(user);

      const populatedUser = await User.findById(user._id)
        .populate('branch', 'name nameEn code address city phone')
        .populate('department', 'name nameEn code description');

      const userData = {
        id: user._id.toString(),
        username: user.username,
        role: user.role,
        name: user.name || '',
        nameEn: user.nameEn || '',
        email: user.email || '',
        phone: user.phone || '',
        isActive: user.isActive,
        lastLogin: user.lastLogin?.toISOString(),
        createdAt: user.createdAt.toISOString(),
        updatedAt: user.updatedAt.toISOString(),
        branchId: populatedUser.branch ? populatedUser.branch._id.toString() : undefined,
        chefDepartment: populatedUser.department ? populatedUser.department._id.toString() : undefined,
        branch: populatedUser.branch ? {
          id: populatedUser.branch._id.toString(),
          name: populatedUser.branch.name,
          nameEn: populatedUser.branch.nameEn || '',
          code: populatedUser.branch.code || '',
          address: populatedUser.branch.address || '',
          city: populatedUser.branch.city || '',
          phone: populatedUser.branch.phone || '',
        } : undefined,
        department: populatedUser.department ? {
          id: populatedUser.department._id.toString(),
          name: populatedUser.department.name,
          nameEn: populatedUser.department.nameEn || '',
          code: populatedUser.department.code || '',
          description: populatedUser.department.description || '',
        } : undefined,
        permissions: getPermissions(user.role),
      };

      res.status(201).json({ 
        success: true, 
        token: accessToken, 
        refreshToken, 
        user: userData 
      });

    } catch (error) {
      console.error(`خطأ في التسجيل ${new Date().toISOString()}:`, error);
      res.status(500).json({ success: false, message: 'حدث خطأ في الخادم' });
    }
  }
);

module.exports = router;