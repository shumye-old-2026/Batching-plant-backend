import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import pg from 'pg';
import argon2 from 'argon2';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import crypto from 'node:crypto';
import { z } from 'zod';
import path from 'node:path';

const { Pool } = pg;

if (!process.env.DATABASE_URL || !process.env.JWT_SECRET || process.env.JWT_SECRET.length < 16) {
  throw new Error('DATABASE_URL and a strong JWT_SECRET are required');
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
});

const app = express();

app.disable('x-powered-by');
app.use(helmet());
app.use(cors({
  origin: (process.env.CORS_ORIGIN || '').split(',').map(s => s.trim()).filter(Boolean),
  credentials: true,
}));
app.use(express.json({ limit: '256kb' }));
app.use(cookieParser());
app.set('trust proxy', 1);

app.use((req, res, next) => {
  req.requestId = crypto.randomUUID();
  res.setHeader('X-Request-Id', req.requestId);
  next();
});

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 100,
  standardHeaders: true,
  legacyHeaders: false,
});
app.use(limiter);

const cookieOptions = {
  httpOnly: true,
  secure: process.env.COOKIE_SECURE === 'true' || process.env.NODE_ENV === 'production',
  sameSite: 'strict',
  path: '/',
};

async function audit(client, req, action, entityType, entityId = null, details = {}) {
  try {
    await client.query(
      `INSERT INTO audit_events (actor_id, actor_username, action, entity_type, entity_id, details)
       VALUES ($1,$2,$3,$4,$5,$6)`,
      [
        req.user?.sub ?? null,
        req.user?.username ?? null,
        action,
        entityType,
        entityId,
        JSON.stringify(details),
      ]
    );
  } catch {
    // Keep auth working even if audit_events table is not migrated yet
  }
}

function extractToken(req) {
  const authHeader = req.headers.authorization || '';
  if (authHeader.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }
  return req.cookies?.bperp_session || null;
}

async function auth(req, res, next) {
  try {
    const token = extractToken(req);
    if (!token) {
      return res.status(401).json({ error: 'Authentication required' });
    }
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    req.user = payload;
    return next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

const roles = (...allowed) => {
  const allowedSet = new Set(allowed.map(r => String(r).toLowerCase()));
  return (req, res, next) => {
    const userRole = String(req.user?.role || '').toLowerCase();
    if (!userRole || !allowedSet.has(userRole)) {
      return res.status(403).json({ error: 'Forbidden' });
    }
    return next();
  };
};

const asyncRoute = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

app.get('/api/health', asyncRoute(async (req, res) => {
  await pool.query('SELECT 1');
  res.json({ status: 'ok' });
}));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 15,
  standardHeaders: true,
  legacyHeaders: false,
});

app.post('/api/auth/login', loginLimiter, asyncRoute(async (req, res) => {
  const schema = z.object({
    username: z.string().trim().min(1).max(120),
    password: z.string().min(1).max(300),
  });

  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Username and password are required' });
  }

  const { username, password } = parsed.data;
  const result = await pool.query(
    `SELECT id, username, password_hash, role, must_change_password
     FROM users
     WHERE username = $1`,
    [username]
  );

  const u = result.rows[0];
  if (!u || !u.password_hash) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  let validPassword = false;
  if (u.password_hash.startsWith('$2')) {
    validPassword = await bcrypt.compare(password, u.password_hash);
  } else {
    validPassword = await argon2.verify(u.password_hash, password);
  }

  if (!validPassword) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  const token = jwt.sign(
    { sub: u.id, username: u.username, role: u.role },
    process.env.JWT_SECRET,
    { expiresIn: '8h', issuer: 'bperp', audience: 'bperp-web' }
  );

  res.cookie('bperp_session', token, { ...cookieOptions, maxAge: 8 * 60 * 60 * 1000 });

  return res.json({
    token,
    user: {
      id: u.id,
      username: u.username,
      role: u.role,
      must_change_password: u.must_change_password,
    },
  });
}));

app.post('/api/auth/logout', auth, asyncRoute(async (req, res) => {
  res.clearCookie('bperp_session', cookieOptions);
  res.json({ ok: true });
}));

app.get('/api/auth/me', auth, (req, res) => {
  res.json({ user: req.user });
});

const orderSchema = z.object({
  orderNo: z.string().trim().min(2).max(48),
  plant: z.enum(['BOLE', 'SARIS', 'GERJI']).optional(),
});

app.post(
  '/api/orders',
  auth,
  roles('admin', 'sys_admin', 'head_office', 'marketing', 'marketing_manager', 'sales_officer'),
  asyncRoute(async (req, res) => {
    const p = orderSchema.safeParse(req.body);
    if (!p.success) {
      return res.status(400).json({ error: 'Invalid order payload' });
    }
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await audit(client, req, 'CREATE_ORDER', 'order', p.data.orderNo, p.data);
      await client.query('COMMIT');
      return res.status(201).json({ ok: true, order: p.data });
    } catch (e) {
      await client.query('ROLLBACK');
      throw e;
    } finally {
      client.release();
    }
  })
);

app.get(
  '/api/orders',
  auth,
  roles('admin', 'sys_admin', 'head_office', 'marketing', 'marketing_manager', 'production', 'store', 'operator', 'finance', 'finance_manager'),
  asyncRoute(async (req, res) => {
    res.json({ orders: [], role: req.user.role });
  })
);

app.post(
  '/api/orders/:id/marketing-decision',
  auth,
  roles('admin', 'sys_admin', 'marketing_manager'),
  asyncRoute(async (req, res) => {
    const schema = z.object({
      decision: z.enum(['APPROVED', 'REJECTED']),
      note: z.string().max(1000).optional(),
    });
    const p = schema.safeParse(req.body);
    if (!p.success) {
      return res.status(400).json({ error: 'Invalid decision' });
    }
    const nextStatus = p.data.decision === 'APPROVED' ? 'PENDING_LAB_APPROVAL' : 'MARKETING_REJECTED';
    res.json({ ok: true, id: req.params.id, status: nextStatus });
  })
);

app.get(
  '/api/reports/summary',
  auth,
  roles('admin', 'sys_admin', 'head_office', 'finance', 'finance_manager'),
  asyncRoute(async (req, res) => {
    res.json({ ok: true, role: req.user.role });
  })
);

app.use((err, req, res, next) => {
  console.error({
    requestId: req.requestId,
    code: err?.code ?? null,
    message: err?.message ?? '',
    stack: err?.stack ?? null,
  });
  if (res.headersSent) return next(err);
  return res.status(500).json({
    error: 'Unexpected server error',
    requestId: req.requestId,
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server running on port ${PORT}`);
});