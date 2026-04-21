const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const speakeasy = require('speakeasy');
const QRCode = require('qrcode');
const { Op } = require('sequelize');
const { User, SitePassword } = require('../models');
const { sendEmail } = require('../config/email');
const rateLimit = require('express-rate-limit');
const { authenticateToken } = require('../middleware/auth');
const { createCaptcha, verifyCaptcha } = require('../utils/captchaImage');
const { SITE_PASSWORD_COOKIE } = require('../middleware/siteAuth');
const router = express.Router();


const WATCHGUARD_IP = '192.168.2.1';
// Лимитеры (без изменений)
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  skip: (req) => req.ip === WATCHGUARD_IP, // Пропускаем проверку для роутера
  
  message: { error: 'Too many login attempts, please try again later' }
});

const resetLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 3,
  skip: (req) => req.ip === WATCHGUARD_IP, // Пропускаем проверку для роутера
  
  message: { error: 'Too many requests, please try again later' }
});

// Валидация пароля
const validatePassword = (password) => {
  const minLength = 8;
  const hasLetter = /[a-zA-Z]/.test(password);
  const hasNumber = /\d/.test(password);
  if (password.length < minLength) return 'Password must be at least 8 characters';
  if (!hasLetter) return 'Password must contain at least one letter';
  if (!hasNumber) return 'Password must contain at least one number';
  return null;
};

// ---------------------- Капча ----------------------
router.get('/captcha', (req, res) => {
  const { id, imageBuffer } = createCaptcha();
  const base64Image = imageBuffer.toString('base64');
  res.json({ id, image: `data:image/png;base64,${base64Image}` });
});

// ---------------------- Регистрация ----------------------
router.post('/register', async (req, res) => {
  try {
    const { username, email, password, captchaId, captchaAnswer } = req.body;
    if (!email || !username || !password || !captchaId || !captchaAnswer) {
      return res.status(400).json({ error: 'All fields are required' });
    }

    if (!verifyCaptcha(captchaId, captchaAnswer)) {
      return res.status(400).json({ error: 'Invalid captcha answer' });
    }

    const passwordError = validatePassword(password);
    if (passwordError) return res.status(400).json({ error: passwordError });

    const existing = await User.findOne({ where: { [Op.or]: [{ username }, { email }] } });
    if (existing) return res.status(400).json({ error: 'Username or email already exists' });

    const password_hash = await bcrypt.hash(password, 10);
    const verificationToken = crypto.randomBytes(32).toString('hex');

    const user = await User.create({
      username,
      email,
      password_hash,
      verification_token: verificationToken,
    });

    const verifyUrl = `${process.env.CLIENT_URL}/verify-email?token=${verificationToken}`;
    const html = `<h1>Welcome!</h1><p>Please verify your email by clicking <a href="${verifyUrl}">here</a></p>`;
    await sendEmail(email, 'Verify your email', html);

    res.status(201).json({ message: 'Registration successful. Please check your email to verify your account.' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------- Подтверждение email ----------------------
router.post('/verify-email', async (req, res) => {
  const { token } = req.body;
  const user = await User.findOne({ where: { verification_token: token } });
  if (!user) return res.status(400).json({ error: 'Invalid or expired token' });

  user.is_verified = true;
  user.verification_token = null;
  await user.save();

  res.json({ message: 'Email verified successfully' });
});

// ---------------------- Двухэтапный логин ----------------------
router.post('/login/init', loginLimiter, async (req, res) => {
  const { usernameOrEmail, password } = req.body;
  const user = await User.findOne({
    where: { [Op.or]: [{ username: usernameOrEmail }, { email: usernameOrEmail }] }
  });
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });
  if (!user.is_verified) return res.status(401).json({ error: 'Please verify your email first' });

  const valid = await bcrypt.compare(password, user.password_hash);
  if (!valid) return res.status(401).json({ error: 'Invalid credentials' });

  // Если капча уже пройдена, сразу возвращаем токен
  if (user.is_captcha_verified) {
    const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, process.env.JWT_SECRET, { expiresIn: '7d' });
    return res.json({ token, user: { id: user.id, username: user.username, email: user.email, role: user.role } });
  }

  // Иначе требуем капчу
  const tempToken = jwt.sign({ id: user.id, purpose: 'login' }, process.env.JWT_SECRET, { expiresIn: '5m' });
  res.json({ requireCaptcha: true, tempToken });
});

router.post('/login/verify', async (req, res) => {
  const { tempToken, captchaId, captchaAnswer } = req.body;
  if (!captchaId || !captchaAnswer) return res.status(400).json({ error: 'Captcha required' });
  if (!verifyCaptcha(captchaId, captchaAnswer)) return res.status(400).json({ error: 'Invalid captcha answer' });

  let decoded;
  try {
    decoded = jwt.verify(tempToken, process.env.JWT_SECRET);
    if (decoded.purpose !== 'login') throw new Error();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired session' });
  }

  const user = await User.findByPk(decoded.id);
  if (!user) return res.status(404).json({ error: 'User not found' });

  // Устанавливаем флаг, что капча пройдена (если ещё нет)
  if (!user.is_captcha_verified) {
    await user.update({ is_captcha_verified: true });
  }

  if (user.two_factor_enabled) return res.json({ requireTwoFactor: true, userId: user.id });

  const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, process.env.JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, user: { id: user.id, username: user.username, email: user.email, role: user.role } });
});

// ---------------------- 2FA верификация ----------------------
router.post('/verify-2fa', async (req, res) => {
  const { userId, code } = req.body;
  const user = await User.findByPk(userId);
  if (!user) return res.status(404).json({ error: 'User not found' });

  const verified = speakeasy.totp.verify({ secret: user.two_factor_secret, encoding: 'base32', token: code });
  if (!verified) return res.status(401).json({ error: 'Invalid 2FA code' });

  const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, process.env.JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, user: { id: user.id, username: user.username, email: user.email, role: user.role } });
});

// ---------------------- Забыли пароль ----------------------
router.post('/forgot-password', resetLimiter, async (req, res) => {
  const { email } = req.body;
  const user = await User.findOne({ where: { email } });
  if (!user) return res.status(404).json({ error: 'Email not found' });

  const token = crypto.randomBytes(32).toString('hex');
  user.reset_password_token = token;
  user.reset_token_expires = new Date(Date.now() + 3600000);
  await user.save();

  const resetUrl = `${process.env.CLIENT_URL}/reset-password?token=${token}`;
  const html = `<h1>Reset your password</h1><p>Click <a href="${resetUrl}">here</a> to reset your password. This link expires in 1 hour.</p>`;
  await sendEmail(email, 'Password reset', html);

  res.json({ message: 'Password reset link sent to your email' });
});

// ---------------------- Сброс пароля ----------------------
router.post('/reset-password', async (req, res) => {
  const { token, newPassword } = req.body;
  const user = await User.findOne({
    where: { reset_password_token: token, reset_token_expires: { [Op.gt]: new Date() } }
  });
  if (!user) return res.status(400).json({ error: 'Invalid or expired token' });

  const passwordError = validatePassword(newPassword);
  if (passwordError) return res.status(400).json({ error: passwordError });

  user.password_hash = await bcrypt.hash(newPassword, 10);
  user.reset_password_token = null;
  user.reset_token_expires = null;
  user.is_captcha_verified = false; // сброс флага капчи
  await user.save();

  res.json({ message: 'Password reset successfully' });
});

// ---------------------- Получить данные текущего пользователя ----------------------
router.get('/me', authenticateToken, async (req, res) => {
  try {
    const user = await User.findByPk(req.user.id, {
      attributes: ['id', 'username', 'email', 'role', 'two_factor_enabled']
    });
    if (!user) return res.status(404).json({ error: 'User not found' });
    res.json(user);
  } catch (err) {
    console.error('Error in /me:', err);
    res.status(500).json({ error: err.message });
  }
});

// ---------------------- Включить 2FA ----------------------
router.post('/enable-2fa', authenticateToken, async (req, res) => {
  const user = await User.findByPk(req.user.id);
  const secret = speakeasy.generateSecret({ length: 20 });
  user.two_factor_secret = secret.base32;
  await user.save();

  const otpauthUrl = speakeasy.otpauthURL({ secret: secret.base32, label: `Messenger:${user.email}`, issuer: 'Messenger' });
  const qrCode = await QRCode.toDataURL(otpauthUrl);
  res.json({ secret: secret.base32, qrCode });
});

router.post('/verify-2fa-setup', authenticateToken, async (req, res) => {
  const { code } = req.body;
  const user = await User.findByPk(req.user.id);
  const verified = speakeasy.totp.verify({ secret: user.two_factor_secret, encoding: 'base32', token: code });
  if (!verified) return res.status(401).json({ error: 'Invalid 2FA code' });

  user.two_factor_enabled = true;
  await user.save();
  res.json({ message: '2FA enabled successfully' });
});

router.post('/disable-2fa', authenticateToken, async (req, res) => {
  const user = await User.findByPk(req.user.id);
  user.two_factor_enabled = false;
  user.two_factor_secret = null;
  await user.save();
  res.json({ message: '2FA disabled' });
});

// ---------------------- Смена пароля ----------------------
router.post('/change-password', authenticateToken, async (req, res) => {
  const { oldPassword, newPassword } = req.body;
  const user = await User.findByPk(req.user.id);
  const valid = await bcrypt.compare(oldPassword, user.password_hash);
  if (!valid) return res.status(401).json({ error: 'Invalid current password' });

  const passwordError = validatePassword(newPassword);
  if (passwordError) return res.status(400).json({ error: passwordError });

  user.password_hash = await bcrypt.hash(newPassword, 10);
  await user.save();
  res.json({ message: 'Password changed successfully' });
});

// ===================== Глобальный пароль сайта =====================
router.post('/verify-site-password', async (req, res) => {
  const { password } = req.body;
  if (!password) return res.status(400).json({ error: 'Password required' });

  const record = await SitePassword.findOne();
  if (!record) return res.status(500).json({ error: 'Site password not set' });

  const isValid = await bcrypt.compare(password, record.password_hash);
  if (!isValid) return res.status(401).json({ error: 'Invalid password' });

  // Устанавливаем cookie с хешем пароля (хранится в record.password_hash)
  res.cookie(SITE_PASSWORD_COOKIE, record.password_hash, {
    httpOnly: true,
    maxAge: 30 * 24 * 60 * 60 * 1000, // 30 дней
    sameSite: 'lax',
    path: '/',
  });
  res.json({ success: true });
});

// Маршрут для принудительного перенаправления всех активных клиентов (вызывается скриптом смены пароля)
router.post('/force-reload-site-password', async (req, res) => {
  const token = req.headers['x-internal-token'];
  if (token !== process.env.INTERNAL_SECRET) {
    return res.status(403).json({ error: 'Forbidden' });
  }

  const io = req.app.get('io');
  if (io) {
    io.emit('force-reload-site-password');
    console.log('Force reload message sent to all clients');
    res.json({ success: true });
  } else {
    console.error('io not available');
  }
  res.json({ success: true });
});
// ==================================================================

module.exports = router;