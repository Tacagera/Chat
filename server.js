const express = require('express');
const http = require('http');
const socketIo = require('socket.io');
const cors = require('cors');
const path = require('path');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const bcrypt = require('bcrypt');
require('dotenv').config();

const { sequelize, SitePassword } = require('./models');
const { setupSocket } = require('./sockets');
const { socketAuth } = require('./middleware/auth');
const { checkSitePassword } = require('./middleware/siteAuth');
const { sendEmail } = require('./config/email');

const authRoutes = require('./routes/auth');
const roomsRoutes = require('./routes/rooms');
const uploadRoutes = require('./routes/upload');
const usersRoutes = require('./routes/users');

const app = express();

// --- НАСТРОЙКИ СЕТИ ---
app.set('trust proxy', 1);
const WATCHGUARD_IP = '192.168.2.1';

app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({
  origin: process.env.CLIENT_URL || 'http://localhost:3000',
  credentials: true,
}));
app.use(express.json({ limit: '10mb' }));
app.use(cookieParser());
app.use(checkSitePassword);
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// --- ЛИМИТЫ ЗАПРОСОВ (Rate Limiting) ---
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 200,
  skip: (req) => req.ip === WATCHGUARD_IP, 
  message: { error: 'Too many requests from this IP' }
});
app.use('/api', apiLimiter);

const strictLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 5,
  skip: (req) => req.ip === WATCHGUARD_IP,
  message: { error: 'Too many registration/login attempts from this IP' }
});
app.use('/api/auth/register', strictLimiter);
app.use('/api/auth/login/init', strictLimiter);

// --- МАРШРУТЫ ---
app.use('/api/auth', authRoutes);
app.use('/api/rooms', roomsRoutes);
app.use('/api/upload', uploadRoutes);
app.use('/api/users', usersRoutes);

const server = http.createServer(app);
const io = socketIo(server, {
  cors: { origin: process.env.CLIENT_URL || 'http://localhost:3000', methods: ['GET', 'POST'] },
  pingTimeout: 60000, // 60 секунд
  pingInterval: 25000, // Проверка каждые 25 сек
});

io.use(socketAuth);
setupSocket(io);

app.set('io', io);

const PORT = process.env.PORT || 5000;

// --- БЕЗОПАСНАЯ ИНИЦИАЛИЗАЦИЯ ПАРОЛЯ САЙТА ---
async function initSitePassword() {
  try {
    // Проверяем наличие пароля, чтобы не сбрасывать его у существующих юзеров
    const existing = await SitePassword.findOne();
    
    if (existing) {
      console.log('✅ Site access password already exists in database. No changes made.');
      return; 
    }

    if (process.env.ADMIN_EMAIL) {
      const newPassword = crypto.randomBytes(16).toString('hex');
      const passwordHash = await bcrypt.hash(newPassword, 10);
      
      await SitePassword.create({
        password_hash: passwordHash,
        updated_at: new Date(),
      });

      const emailSubject = 'Site access password initialized';
      const emailHtml = `<h1>Site password</h1><p>Your initial password is:</p><p><strong>${newPassword}</strong></p><p>Keep it safe.</p>`;
      await sendEmail(process.env.ADMIN_EMAIL, emailSubject, emailHtml);
      
      console.log(`🚀 Database was empty. Initial password created and sent to ${process.env.ADMIN_EMAIL}`);
    } else {
      console.warn('⚠️ ADMIN_EMAIL not set and no password in DB. Skipping init.');
    }
  } catch (err) {
    console.error('❌ Error initializing site password:', err);
  }
}

// --- ЗАПУСК ---
sequelize.authenticate()
  .then(() => {
    console.log('📦 Database connected');
    return sequelize.sync({ alter: true });
  })
  .then(async () => {
    await initSitePassword();
    server.listen(PORT, () => {
        console.log(`🚀 Server running on port ${PORT}`);
        console.log(`ℹ️ Trust Proxy is enabled. WatchGuard IP: ${WATCHGUARD_IP}`);
    });
  })
  .catch(err => console.error('❌ Database connection error:', err));
