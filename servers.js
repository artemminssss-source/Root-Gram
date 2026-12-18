const express = require('express');
const nodemailer = require('nodemailer');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');

const app = express();
app.use(express.json());
app.use(express.static('public'));

const codes = new Map();          // email -> { code, expires, attempts }
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const CODE_TTL = 5 * 60 * 1000;   // 5 минут
const MAX_ATTEMPTS = 5;

// --- rate limit по IP (простой, in-memory) ---
const ipHits = new Map();
function rateLimit(req, res, next) {
  const ip = req.ip;
  const now = Date.now();
  const rec = ipHits.get(ip) || { count: 0, reset: now + 60_000 };
  if (now > rec.reset) { rec.count = 0; rec.reset = now + 60_000; }
  rec.count++;
  ipHits.set(ip, rec);
  if (rec.count > 10) return res.status(429).json({ ok: false, message: 'Слишком много запросов' });
  next();
}

// --- почта ---
const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST || 'smtp.gmail.com',
  port: Number(process.env.SMTP_PORT || 587),
  secure: false,
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS
  }
});

// --- отправка кода ---
app.post('/send-code', rateLimit, async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ ok: false, message: 'Некорректная почта' });
  }

  const code = crypto.randomInt(100000, 999999).toString();
  codes.set(email, { code, expires: Date.now() + CODE_TTL, attempts: 0 });

  try {
    await transporter.sendMail({
      from: process.env.EMAIL_USER,
      to: email,
      subject: 'Код подтверждения',
      text: `Ваш код: ${code}. Действует 5 минут.`
    });
    res.json({ ok: true, message: 'Код отправлен' });
  } catch (e) {
    console.error('SMTP error:', e.message);
    res.status(500).json({ ok: false, message: 'Не удалось отправить письмо' });
  }
});

// --- проверка кода ---
app.post('/verify', rateLimit, (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const code = String(req.body.code || '').trim();
  const rec = codes.get(email);

  if (!rec || Date.now() > rec.expires) {
    codes.delete(email);
    return res.json({ ok: false, message: 'Код истёк' });
  }
  if (rec.attempts >= MAX_ATTEMPTS) {
    codes.delete(email);
    return res.json({ ok: false, message: 'Слишком много попыток' });
  }
  rec.attempts++;

  if (rec.code !== code) {
    return res.json({ ok: false, message: 'Неверный код' });
  }

  codes.delete(email);
  const token = jwt.sign({ email }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ ok: true, message: 'Успех', token });
});

// --- защищённый эндпоинт (пример) ---
app.get('/me', (req, res) => {
  const auth = req.headers.authorization || '';
  const token = auth.replace('Bearer ', '');
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    res.json({ ok: true, email: payload.email });
  } catch {
    res.status(401).json({ ok: false, message: 'Не авторизован' });
  }
});

const port = process.env.PORT || 3000;
app.listen(port, '0.0.0.0', () => console.log('listening on ' + port));
