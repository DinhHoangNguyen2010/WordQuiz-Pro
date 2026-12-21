require('dotenv').config();
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 3000;
const MONGODB_URI = process.env.MONGODB_URI;
const JWT_SECRET = process.env.JWT_SECRET || 'wordquiz_secret_key_change_in_render';
const TEACHER_INVITE_CODE = process.env.TEACHER_CODE || 'GVHOA11';

app.use(cors());
app.use(express.json({ limit: '5mb' }));
app.use(express.static(__dirname));

if (!MONGODB_URI) {
  console.error('Thiếu biến môi trường MONGODB_URI');
  process.exit(1);
}

mongoose
  .connect(MONGODB_URI)
  .then(() => console.log('Đã kết nối MongoDB Atlas'))
  .catch((err) => {
    console.error('Lỗi kết nối MongoDB:', err.message);
    process.exit(1);
  });

// --- Helper mã hóa mật khẩu & token (không cần cài thêm thư viện ngoài) ---
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, key] = String(stored || '').split(':');
  if (!salt || !key) return false;
  const hashBuf = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  if (hashBuf.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(hashBuf, keyBuf);
}

function signToken(payload) {
  const data = Buffer.from(JSON.stringify({ ...payload, exp: Date.now() + 7 * 24 * 3600 * 1000 })).toString('base64url');
  const sig = crypto.createHmac('sha256', JWT_SECRET).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyToken(token) {
  try {
    const [data, sig] = String(token || '').split('.');
    if (!data || !sig) return null;
    const expected = crypto.createHmac('sha256', JWT_SECRET).update(data).digest('base64url');
    if (sig !== expected) return null;
    const payload = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (payload.exp && Date.now() > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

function getAuthUser(req) {
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ')) return null;
  return verifyToken(auth.slice(7));
}

// --- Schemas ---
const userSchema = new mongoose.Schema(
  {
    username: { type: String, required: true, unique: true, lowercase: true, trim: true, minlength: 3, maxlength: 40 },
    passwordHash: { type: String, required: true },
    fullName: { type: String, required: true, trim: true, maxlength: 60 },
    className: { type: String, default: '', trim: true, maxlength: 40 },
    role: { type: String, enum: ['student', 'teacher'], default: 'student' }
  },
  { timestamps: true }
);

const scoreSchema = new mongoose.Schema(
  {
    userId: { type: String, default: null },
    name: { type: String, required: true, trim: true, maxlength: 60 },
    className: { type: String, default: 'Khách', trim: true, maxlength: 40 },
    role: { type: String, default: 'guest', enum: ['guest', 'student', 'teacher'] },
    quizId: { type: String, required: true, trim: true },
    quizTitle: { type: String, default: '', trim: true },
    score: { type: Number, required: true, min: 0 },
    correctCount: { type: Number, default: 0, min: 0 },
    totalCount: { type: Number, default: 0, min: 0 },
    durationSec: { type: Number, default: 0, min: 0 }
  },
  { timestamps: true }
);
scoreSchema.index({ quizId: 1, score: -1, durationSec: 1, createdAt: 1 });

const examSchema = new mongoose.Schema(
  {
    id: { type: String, required: true, unique: true, trim: true },
    title: { type: String, required: true, trim: true },
    subject: { type: String, default: 'Hóa học 11', trim: true },
    startTime: { type: Date, default: null },
    endTime: { type: Date, default: null },
    durationMinutes: { type: Number, default: 45, min: 1 },
    createdBy: { type: String, default: 'Giáo viên', trim: true },
    questions: { type: Array, default: [] }
  },
  { timestamps: true }
);

const User = mongoose.model('User', userSchema);
const Score = mongoose.model('Score', scoreSchema);
const Exam = mongoose.model('Exam', examSchema);

// --- Routes ---
app.get('/api/health', (req, res) => {
  res.json({ ok: true, status: 'WordQuiz API đang chạy' });
});

// Đăng ký tài khoản (Học sinh hoặc Giáo viên)
app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, password, fullName, className, role, teacherCode } = req.body || {};
    const u = String(username || '').trim().toLowerCase();
    const p = String(password || '');
    const fn = String(fullName || '').trim();
    const targetRole = role === 'teacher' ? 'teacher' : 'student';

    if (u.length < 3 || !/^[a-z0-9_.-]+$/.test(u)) {
      return res.status(400).json({ error: 'Tên đăng nhập tối thiểu 3 ký tự (chỉ chữ không dấu, số, _, ., -)' });
    }
    if (p.length < 4) {
      return res.status(400).json({ error: 'Mật khẩu tối thiểu 4 ký tự' });
    }
    if (!fn) {
      return res.status(400).json({ error: 'Vui lòng nhập họ và tên' });
    }
    if (targetRole === 'teacher' && String(teacherCode || '').trim() !== TEACHER_INVITE_CODE) {
      return res.status(403).json({ error: 'Mã mời giáo viên không đúng' });
    }

    const exists = await User.findOne({ username: u }).lean();
    if (exists) {
      return res.status(409).json({ error: 'Tên đăng nhập đã tồn tại' });
    }

    const user = await User.create({
      username: u,
      passwordHash: hashPassword(p),
      fullName: fn.slice(0, 60),
      className: String(className || (targetRole === 'teacher' ? 'Giáo viên' : '')).trim().slice(0, 40),
      role: targetRole
    });

    const token = signToken({ id: String(user._id), username: user.username, role: user.role, fullName: user.fullName, className: user.className });
    res.status(201).json({
      token,
      user: { id: user._id, username: user.username, fullName: user.fullName, className: user.className, role: user.role }
    });
  } catch (err) {
    res.status(500).json({ error: 'Lỗi đăng ký tài khoản' });
  }
});

// Đăng nhập tài khoản
app.post('/api/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body || {};
    const u = String(username || '').trim().toLowerCase();
    const p = String(password || '');

    if (!u || !p) {
      return res.status(400).json({ error: 'Vui lòng nhập tên đăng nhập và mật khẩu' });
    }

    const user = await User.findOne({ username: u });
    if (!user || !verifyPassword(p, user.passwordHash)) {
      return res.status(401).json({ error: 'Sai tên đăng nhập hoặc mật khẩu' });
    }

    const token = signToken({ id: String(user._id), username: user.username, role: user.role, fullName: user.fullName, className: user.className });
    res.json({
      token,
      user: { id: user._id, username: user.username, fullName: user.fullName, className: user.className, role: user.role }
    });
  } catch (err) {
    res.status(500).json({ error: 'Lỗi đăng nhập' });
  }
});

// Kiểm tra phiên đăng nhập hiện tại
app.get('/api/auth/me', async (req, res) => {
  const payload = getAuthUser(req);
  if (!payload) return res.status(401).json({ error: 'Chưa đăng nhập' });
  const user = await User.findById(payload.id).select('-passwordHash').lean();
  if (!user) return res.status(401).json({ error: 'Tài khoản không tồn tại' });
  res.json({ user: { id: user._id, username: user.username, fullName: user.fullName, className: user.className, role: user.role } });
});

// Lấy bảng xếp hạng
app.get('/api/scores', async (req, res) => {
  try {
    const filter = {};
    if (req.query.quizId && req.query.quizId !== 'ALL') {
      filter.quizId = String(req.query.quizId).trim();
    }
    const items = await Score.find(filter)
      .sort({ score: -1, durationSec: 1, createdAt: 1 })
      .limit(50)
      .lean();
    res.json({ scores: items });
  } catch {
    res.status(500).json({ error: 'Không tải được bảng xếp hạng' });
  }
});

// Lưu điểm mới
app.post('/api/scores', async (req, res) => {
  try {
    const authUser = getAuthUser(req);
    const {
      name,
      className,
      role,
      quizId,
      quizTitle,
      score,
      correctCount,
      totalCount,
      durationSec
    } = req.body || {};

    const finalName = authUser ? authUser.fullName : String(name || '').trim();
    const finalClass = authUser ? (authUser.className || (authUser.role === 'teacher' ? 'Giáo viên' : 'Học sinh')) : String(className || 'Khách').trim();
    const finalRole = authUser ? authUser.role : (role === 'teacher' ? 'teacher' : 'guest');

    if (!finalName || !quizId || typeof score !== 'number') {
      return res.status(400).json({ error: 'Thiếu thông tin tên, mã đề hoặc điểm số' });
    }

    const created = await Score.create({
      userId: authUser ? authUser.id : null,
      name: finalName.slice(0, 60),
      className: finalClass.slice(0, 40),
      role: finalRole,
      quizId: String(quizId).trim(),
      quizTitle: String(quizTitle || '').trim(),
      score: Math.max(0, Number(score)),
      correctCount: Math.max(0, Number(correctCount || 0)),
      totalCount: Math.max(0, Number(totalCount || 0)),
      durationSec: Math.max(0, Number(durationSec || 0))
    });

    res.status(201).json({ score: created });
  } catch {
    res.status(500).json({ error: 'Không lưu được điểm số' });
  }
});

// Lấy danh sách đề thi
app.get('/api/exams', async (req, res) => {
  try {
    const exams = await Exam.find().sort({ createdAt: -1 }).lean();
    res.json({ exams });
  } catch {
    res.status(500).json({ error: 'Không tải được danh sách đề thi' });
  }
});

// Thầy cô tạo/cập nhật đề thi (yêu cầu đăng nhập tài khoản teacher)
app.post('/api/exams', async (req, res) => {
  try {
    const authUser = getAuthUser(req);
    if (!authUser || authUser.role !== 'teacher') {
      return res.status(403).json({ error: 'Chỉ tài khoản Thầy cô đã đăng nhập mới có quyền tạo/sửa đề' });
    }

    const { id, title, subject, startTime, endTime, durationMinutes, questions } = req.body || {};
    if (!id || !title) {
      return res.status(400).json({ error: 'Thiếu mã đề (id) hoặc tên đề (title)' });
    }

    const updated = await Exam.findOneAndUpdate(
      { id: String(id).trim() },
      {
        id: String(id).trim(),
        title: String(title).trim(),
        subject: String(subject || 'Hóa học 11').trim(),
        startTime: startTime ? new Date(startTime) : null,
        endTime: endTime ? new Date(endTime) : null,
        durationMinutes: Number(durationMinutes || 45),
        createdBy: authUser.fullName || 'Giáo viên',
        questions: Array.isArray(questions) ? questions : []
      },
      { upsert: true, new: true, setDefaultsOnInsert: true }
    );

    res.json({ exam: updated });
  } catch {
    res.status(500).json({ error: 'Không lưu được đề thi' });
  }
});

// Phục vụ trang chủ
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, () => {
  console.log(`Server chạy tại cổng ${PORT}`);
});
