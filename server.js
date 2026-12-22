require('dotenv').config();
const path = require('path'), crypto = require('crypto'), express = require('express'), mongoose = require('mongoose');
const { MONGODB_URI, TEACHER_CODE, PORT = 3000 } = process.env;
if (!MONGODB_URI) { console.error('Thiếu biến môi trường MONGODB_URI (chuỗi kết nối MongoDB Atlas)'); process.exit(1); }
// Không đặt JWT_SECRET thì tạo khóa từ chuỗi kết nối (vốn đã bí mật)
const JWT_SECRET = process.env.JWT_SECRET || crypto.createHash('sha256').update('jwt:' + MONGODB_URI).digest('hex');
if (!TEACHER_CODE) console.warn('Chưa đặt TEACHER_CODE: tạm khóa đăng ký giáo viên mới');
const S = (name, def, opt) => mongoose.model(name, new mongoose.Schema(def, { timestamps: true, ...opt }));
const User = S('User', { username: { type: String, unique: true }, passwordHash: String, fullName: String, className: String, role: String });
const Exam = S('Exam', { id: { type: String, unique: true }, title: String, subject: String, startTime: Date, endTime: Date, durationMinutes: Number, createdBy: String, owner: String, questions: Array });
const Score = S('Score', { userId: String, name: String, className: String, role: String, quizId: String, quizTitle: String, score: Number, correctCount: Number, totalCount: Number, durationSec: Number });
const attemptSchema = new mongoose.Schema({ userId: String, quizId: String, startedAt: Date, done: Boolean });
attemptSchema.index({ userId: 1, quizId: 1 }, { unique: true });
const Attempt = mongoose.model('Attempt', attemptSchema);

const app = express();
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));
// index.html đặt ở public/ hay ở thư mục gốc đều chạy
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
const hmac = d => crypto.createHmac('sha256', JWT_SECRET).update(d).digest('base64url');
const scrypt = (p, salt) => crypto.scryptSync(p, salt, 64).toString('hex');
const fail = (code, msg) => { throw Object.assign(new Error(msg), { code_: code }); };
const route = (method, url, role, fn) => app[method]('/api' + url, async (req, res) => {
  try {
    const g = req.body?.guest;
    if (role === 'guest' && !req.headers.authorization?.split('Bearer ')[1]) {
      if (!/^[a-z0-9]{6,20}$/.test(g?.id) || !String(g.name || '').trim()) fail(400, 'Khách cần nhập họ tên');
      req.user = { id: 'guest:' + g.id, fullName: String(g.name).slice(0, 60), className: String(g.className || 'Khách').slice(0, 40), role: 'guest' };
    } else if (role) {
      const [d, sig] = (req.headers.authorization || '').replace('Bearer ', '').split('.');
      if (!d || sig !== hmac(d)) fail(401, 'Hãy đăng nhập lại');
      const t = JSON.parse(Buffer.from(d, 'base64url'));
      req.user = t.exp > Date.now() && await User.findById(t.id);
      if (!req.user) fail(401, 'Hãy đăng nhập lại');
      if (role === 'teacher' && req.user.role !== 'teacher') fail(403, 'Chỉ giáo viên được dùng chức năng này');
    }
    res.json(await fn(req));
  } catch (e) {
    if (!e.code_) console.error(e);
    res.status(e.code_ || 500).json({ error: e.code_ ? e.message : 'Máy chủ gặp lỗi, thử lại sau' });
  }
});
const optional = async req => {
  const [d, sig] = (req.headers.authorization || '').replace('Bearer ', '').split('.');
  return d && sig === hmac(d) ? User.findById(JSON.parse(Buffer.from(d, 'base64url')).id) : null;
};
const session = u => {
  const d = Buffer.from(JSON.stringify({ id: u.id, exp: Date.now() + 7 * 864e5 })).toString('base64url');
  return { token: d + '.' + hmac(d), user: { fullName: u.fullName, role: u.role } };
};
route('post', '/register', null, async ({ body: b }) => {
  const username = String(b.username || '').trim().toLowerCase(), pw = String(b.password || ''), fullName = String(b.fullName || '').trim().slice(0, 60);
  if (!/^[a-z0-9_.-]{3,40}$/.test(username) || pw.length < 6 || !fullName) fail(400, 'Cần họ tên, tên đăng nhập không dấu (từ 3 ký tự), mật khẩu từ 6 ký tự');
  if (b.teacherCode && b.teacherCode !== TEACHER_CODE) fail(403, 'Mã giáo viên không đúng');
  if (await User.exists({ username })) fail(409, 'Tên đăng nhập đã tồn tại');
  const salt = crypto.randomBytes(16).toString('hex');
  return session(await User.create({ username, fullName, className: String(b.className || '').slice(0, 40), role: b.teacherCode ? 'teacher' : 'student', passwordHash: salt + ':' + scrypt(pw, salt) }));
});
route('post', '/login', null, async ({ body: b }) => {
  const u = await User.findOne({ username: String(b.username || '').trim().toLowerCase() });
  const [salt, key] = (u?.passwordHash || '').split(':');
  if (!key || scrypt(String(b.password || ''), salt) !== key) fail(401, 'Sai tên đăng nhập hoặc mật khẩu');
  return session(u);
});
const mine = (e, u) => e.owner ? e.owner === u.id : e.createdBy === u.fullName;
const findExam = async id => (await Exam.findOne({ id: String(id) })) || fail(404, 'Không tìm thấy đề');
const ownExam = async req => { const e = await findExam(req.params.id); if (!mine(e, req.user)) fail(403, 'Đây là đề của giáo viên khác'); return e; };

route('get', '/exams', null, async req => { const user = await optional(req); return (await Exam.find().sort({ createdAt: -1 })).map(e => ({
  id: e.id, title: e.title, subject: e.subject, startTime: e.startTime, endTime: e.endTime,
  durationMinutes: e.durationMinutes, count: e.questions.length, createdBy: e.createdBy, mine: !!user && mine(e, user) })); });
route('get', '/scores', null, ({ query }) => Score.find(query.quizId ? { quizId: String(query.quizId) } : {}, '-userId').sort({ score: -1, durationSec: 1, createdAt: 1 }).limit(50));
route('get', '/exams/:id', 'teacher', ownExam);
route('post', '/exams', 'teacher', async ({ body: b, user }) => {
  const qs = b.questions;
  if (!String(b.title || '').trim() || !Array.isArray(qs) || !qs.length || !qs.every(q => q.q && q.options?.length > 1 && q.options[q.answer] !== undefined)) fail(400, 'Đề cần có tên, và mỗi câu cần đủ lựa chọn cùng đáp án');
  if (b.startTime && b.endTime && new Date(b.startTime) >= new Date(b.endTime)) fail(400, 'Giờ đóng phải sau giờ mở');
  const old = b.id && await findExam(b.id);
  if (old && !mine(old, user)) fail(403, 'Đây là đề của giáo viên khác');
  const e = old || new Exam({ id: 'DE' + crypto.randomBytes(3).toString('hex').toUpperCase() });
  e.set({ title: b.title, subject: b.subject, startTime: b.startTime || null, endTime: b.endTime || null, durationMinutes: Math.max(1, +b.durationMinutes || 45), questions: qs, createdBy: user.fullName, owner: user.id });
  await e.save(); return { id: e.id };
});
route('delete', '/exams/:id', 'teacher', async req => { await (await ownExam(req)).deleteOne(); return {}; });
route('get', '/exams/:id/results', 'teacher', async req => Score.find({ quizId: (await ownExam(req)).id }).sort({ score: -1, durationSec: 1 }));

route('post', '/exams/:id/start', 'guest', async ({ params, user }) => {
  const e = await findExam(params.id), now = Date.now();
  if (e.startTime > now) fail(403, 'Đề chưa mở');
  if (e.endTime && e.endTime < now) fail(403, 'Đề đã đóng');
  const a = await Attempt.findOneAndUpdate({ userId: user.id, quizId: e.id }, { $setOnInsert: { startedAt: new Date(), done: false } }, { upsert: true, new: true });
  if (a.done) fail(409, 'Bạn đã nộp đề này rồi');
  const limit = Math.min(+a.startedAt + e.durationMinutes * 60000, +e.endTime || Infinity);
  return { id: e.id, title: e.title, secondsLeft: Math.max(0, Math.round((limit - now) / 1000)), questions: e.questions.map(q => ({ q: q.q, options: q.options })) };
});
route('post', '/exams/:id/submit', 'guest', async ({ params, user, body }) => {
  const e = await findExam(params.id);
  const a = await Attempt.findOneAndUpdate({ userId: user.id, quizId: e.id, done: false }, { done: true });
  if (!a) fail(409, 'Không có bài đang làm');
  const sec = Math.round((Date.now() - a.startedAt) / 1000);
  const late = sec > e.durationMinutes * 60 + 30 || (e.endTime && Date.now() > +e.endTime + 30000);
  const total = e.questions.length, correct = late ? 0 : e.questions.filter((q, i) => body.answers?.[i] === q.answer).length;
  const score = Math.round(correct / total * 1000) / 100;
  await Score.create({ userId: user.id, name: user.fullName, className: user.className, role: user.role, quizId: e.id, quizTitle: e.title, score, correctCount: correct, totalCount: total, durationSec: sec });
  return { score, correct, total, late };
});
mongoose.connect(MONGODB_URI).then(() => app.listen(PORT, () => console.log('http://localhost:' + PORT)))
  .catch(e => { console.error('Không kết nối được MongoDB Atlas:', e.message, '- kiểm tra mật khẩu trong MONGODB_URI và mục Network Access trên Atlas'); process.exit(1); });
