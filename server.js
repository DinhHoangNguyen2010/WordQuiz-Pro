require('dotenv').config();
const path = require('path'), crypto = require('crypto'), express = require('express'), mongoose = require('mongoose');
const { MONGODB_URI, TEACHER_CODE, PORT = 3000 } = process.env;
if (!MONGODB_URI) { console.error('Thiếu biến môi trường MONGODB_URI (chuỗi kết nối MongoDB Atlas)'); process.exit(1); }
// Không đặt JWT_SECRET thì tạo khóa từ chuỗi kết nối (vốn đã bí mật)
const JWT_SECRET = process.env.JWT_SECRET || crypto.createHash('sha256').update('jwt:' + MONGODB_URI).digest('hex');
if (!TEACHER_CODE) console.warn('Chưa đặt TEACHER_CODE: tạm khóa đăng ký giáo viên mới');
const S = (name, def, opt) => mongoose.model(name, new mongoose.Schema(def, { timestamps: true, ...opt }));
const User = S('User', { username: { type: String, unique: true }, passwordHash: String, fullName: String, className: String, role: String });
const Exam = S('Exam', { id: { type: String, unique: true }, title: String, subject: String, startTime: Date, endTime: Date, durationMinutes: Number, createdBy: String, owner: String, questions: Array, instant: Boolean, shuffle: Boolean, code: String, classId: String });
const Klass = S('Class', { owner: { type: String, unique: true }, teacher: String, name: String, code: { type: String, unique: true }, members: [String] });
const Score = S('Score', { userId: String, name: String, className: String, role: String, quizId: String, quizTitle: String, score: Number, correctCount: Number, totalCount: Number, durationSec: Number, essays: Array, earned: Number, max: Number, pending: Boolean });
const attemptSchema = new mongoose.Schema({ userId: String, quizId: String, startedAt: Date, done: Boolean, checked: Object });
attemptSchema.index({ userId: 1, quizId: 1 }, { unique: true });
const Attempt = mongoose.model('Attempt', attemptSchema);

const app = express();
app.set('trust proxy', 1); // Render đứng sau proxy, cần để lấy đúng IP người dùng
app.use(express.json({ limit: '2mb' }));
// Web chỉ dùng index.html ở thư mục gốc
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
// Chặn dò mã phòng: mỗi IP được nhập sai tối đa 30 lần trong 5 phút cho mỗi đề
const wrong = new Map();
const checkCode = (e, req) => {
  if (!e.code || (req.user.role === 'teacher' && mine(e, req.user))) return;
  const key = req.ip + '|' + e.id, now = Date.now();
  let w = wrong.get(key);
  if (!w || w.until < now) w = { n: 0, until: now + 5 * 60000 };
  if (w.n >= 30) fail(429, 'Nhập sai mã quá nhiều lần, hãy thử lại sau 5 phút');
  if (String(req.body?.code || '').trim().toLowerCase() === e.code.toLowerCase()) return;
  w.n++; wrong.set(key, w);
  fail(403, 'Mã phòng không đúng');
};
const findExam = async id => (await Exam.findOne({ id: String(id) })) || fail(404, 'Không tìm thấy đề');
const ownExam = async req => { const e = await findExam(req.params.id); if (!mine(e, req.user)) fail(403, 'Đây là đề của giáo viên khác'); return e; };

// Đề của lớp chỉ dành cho giáo viên ra đề và thành viên lớp
const canSee = async (e, u) => !e.classId || (!!u && (u.role === 'teacher' && mine(e, u) || !!await Klass.exists({ _id: e.classId, members: u.id })));
route('get', '/classes', 'user', async ({ user }) => Promise.all((await Klass.find({ $or: [{ owner: user.id }, { members: user.id }] })).map(async k => {
  const own = k.owner === user.id;
  return { id: k.id, name: k.name, teacher: k.teacher, own, code: own ? k.code : undefined,
    members: own ? (await User.find({ _id: { $in: k.members } })).map(m => ({ id: m.id, name: m.fullName, className: m.className })) : undefined };
})));
route('post', '/classes', 'teacher', async ({ user, body }) => {
  const name = String(body.name || '').trim().slice(0, 60);
  if (!name) fail(400, 'Cần tên lớp');
  if (await Klass.exists({ owner: user.id })) fail(409, 'Bạn đã có lớp rồi');
  await Klass.create({ owner: user.id, teacher: user.fullName, name, code: crypto.randomBytes(3).toString('hex').toUpperCase() });
  return {};
});
route('post', '/classes/join', 'user', async ({ user, body }) => {
  const code = String(body.code || '').trim().toUpperCase();
  if (!await Klass.findOneAndUpdate({ code, owner: { $ne: user.id } }, { $addToSet: { members: user.id } })) fail(404, 'Không tìm thấy lớp với mã này');
  return {};
});
route('delete', '/classes/members/:uid', 'teacher', async ({ user, params }) => { await Klass.updateOne({ owner: user.id }, { $pull: { members: params.uid } }); return {}; });

route('get', '/exams', null, async req => { const user = await optional(req); const ids = user ? (await Klass.find({ members: user.id })).map(k => k.id) : []; return (await Exam.find().sort({ createdAt: -1 })).filter(e => !e.classId || ids.includes(e.classId) || (user && mine(e, user))).map(e => ({ classId: e.classId || '',
  id: e.id, title: e.title, subject: e.subject, startTime: e.startTime, endTime: e.endTime,
  durationMinutes: e.durationMinutes, count: e.questions.length, createdBy: e.createdBy, locked: !!e.code, mine: !!user && mine(e, user) })); });
route('get', '/scores', null, async req => {
  const u = await optional(req), g = String(req.query.guest || ''), me = u ? u.id : 'guest:' + g, quizId = String(req.query.quizId || '');
  const ex = await Exam.findOne({ id: quizId });
  if (ex && !await canSee(ex, u)) fail(403, 'Đề này dành cho thành viên lớp');
  const all = await Score.find({ quizId }, '-essays').sort({ score: -1, durationSec: 1, createdAt: 1 });
  const view = r => ({ name: r.name, className: r.className, score: r.score, correct: r.correctCount, total: r.totalCount, durationSec: r.durationSec, pending: r.pending, at: r.createdAt, me: r.userId === me });
  const seen = new Set(), best = all.filter(r => !seen.has(r.userId) && seen.add(r.userId)).map((r, i) => ({ rank: i + 1, ...view(r) }));
  return { people: best.length, top: best.filter(r => r.rank <= 50 || r.me), mine: all.filter(r => r.userId === me).sort((a, b) => b.createdAt - a.createdAt).map(view) };
});
route('get', '/exams/:id', 'teacher', ownExam);
route('post', '/exams', 'teacher', async ({ body: b, user }) => {
  const qs = b.questions;
  if (!String(b.title || '').trim() || !Array.isArray(qs) || !qs.length || !qs.every(q => q.q && q.points > 0 && (q.type === 'essay' || (q.type === 'short' ? String(q.answer || '').trim()
    : q.type === 'ds' ? q.options?.length > 1 && q.answer?.length === q.options.length : q.options?.[q.answer] !== undefined)))) fail(400, 'Đề cần có tên, và mỗi câu cần đủ lựa chọn cùng đáp án');
  if (b.startTime && b.endTime && new Date(b.startTime) >= new Date(b.endTime)) fail(400, 'Giờ đóng phải sau giờ mở');
  const old = b.id && await findExam(b.id);
  if (old && !mine(old, user)) fail(403, 'Đây là đề của giáo viên khác');
  const e = old || new Exam({ id: 'DE' + crypto.randomBytes(3).toString('hex').toUpperCase() });
  const klass = b.forClass && await Klass.findOne({ owner: user.id });
  if (b.forClass && !klass) fail(400, 'Hãy tạo lớp trước (mục Lớp học)');
  e.set({ classId: klass ? klass.id : '', title: b.title, subject: b.subject, startTime: b.startTime || null, endTime: b.endTime || null, durationMinutes: Math.max(1, +b.durationMinutes || 45), questions: qs, code: String(b.code || '').trim().slice(0, 20), instant: !!b.instant, shuffle: !!b.shuffle, createdBy: user.fullName, owner: user.id });
  await e.save(); return { id: e.id };
});
route('delete', '/exams/:id', 'teacher', async req => { await (await ownExam(req)).deleteOne(); return {}; });
route('get', '/exams/:id/results', 'teacher', async req => Score.find({ quizId: (await ownExam(req)).id }).sort({ score: -1, durationSec: 1 }));

route('delete', '/exams/:id/results', 'teacher', async req => {
  const { id } = await ownExam(req);
  await Score.deleteMany({ quizId: id }); await Attempt.deleteMany({ quizId: id }); return {};
});
route('post', '/exams/:id/start', 'guest', async req => {
  const { params, user } = req, e = await findExam(params.id), now = Date.now();
  if (e.startTime > now) fail(403, 'Đề chưa mở');
  if (e.endTime && e.endTime < now) fail(403, 'Đề đã đóng');
  if (!await canSee(e, user)) fail(403, 'Đề này dành cho thành viên lớp');
  checkCode(e, req);
  // Đã nộp hoặc đã quá giờ thì mở lượt làm mới
  await Attempt.updateOne({ userId: user.id, quizId: e.id, $or: [{ done: true }, { startedAt: { $lt: new Date(now - e.durationMinutes * 60000 - 30000) } }] }, { startedAt: new Date(), done: false, checked: {} });
  const a = await Attempt.findOneAndUpdate({ userId: user.id, quizId: e.id }, { $setOnInsert: { startedAt: new Date(), done: false } }, { upsert: true, new: true });
  const limit = Math.min(+a.startedAt + e.durationMinutes * 60000, +e.endTime || Infinity);
  const checked = {};
  for (const [i, c] of Object.entries(a.checked || {})) checked[i] = { given: c.v, answer: e.questions[i]?.answer };
  return { shuffle: e.shuffle, seed: hmac(user.id + +a.startedAt), instant: e.instant, checked, id: e.id, title: e.title, secondsLeft: Math.max(0, Math.round((limit - now) / 1000)), questions: e.questions.map(q => ({ q: q.q, type: q.type, options: q.options })) };
});
route('post', '/exams/:id/check', 'guest', async ({ params, user, body }) => {
  const e = await findExam(params.id), n = body.n, q = Number.isInteger(n) && e.questions[n];
  if (!e.instant || !q || q.type === 'essay') fail(403, 'Câu này không xem được đáp án');
  const a = await Attempt.findOne({ userId: user.id, quizId: e.id, done: false });
  if (!a || Date.now() > +a.startedAt + e.durationMinutes * 60000 || (e.endTime && Date.now() > +e.endTime)) fail(409, 'Đã hết giờ làm bài');
  // Chỉ ghi lần xác nhận đầu tiên, sau khi xem đáp án không đổi được nữa
  await Attempt.updateOne({ _id: a._id, done: false, ['checked.' + n]: { $exists: false } }, { $set: { ['checked.' + n]: { v: body.answer ?? null } } });
  return { given: (await Attempt.findById(a._id)).checked[n].v, answer: q.answer };
});
route('post', '/exams/:id/submit', 'guest', async ({ params, user, body }) => {
  const e = await findExam(params.id);
  const a = await Attempt.findOneAndUpdate({ userId: user.id, quizId: e.id, done: false }, { done: true });
  if (!a) fail(409, 'Không có bài đang làm');
  const sec = Math.round((Date.now() - a.startedAt) / 1000);
  const late = sec > e.durationMinutes * 60 + 30 || (e.endTime && Date.now() > +e.endTime + 30000);
  const norm = v => String(v ?? '').toLowerCase().replace(/\s+/g, '').replace(/,/g, '.');
  let earned = 0, max = 0, correct = 0, total = 0; const essays = [];
  e.questions.forEach((q, i) => {
    const pts = q.points || 1, x = a.checked?.[i] ? a.checked[i].v : body.answers?.[i]; max += pts;
    if (q.type === 'essay') return essays.push({ q: q.q, text: String(x || '').slice(0, 5000), max: pts, points: null });
    total++;
    let part = 0;
    if (q.type === 'ds') {
      const right = q.answer.filter((v, j) => x?.[j] === v).length;
      part = right === q.answer.length ? 1 : [0, 0.1, 0.25, 0.5][right] || 0;
    } else part = +(q.type === 'short' ? norm(x) === norm(q.answer) : x === q.answer);
    if (late) part = 0;
    if (part === 1) correct++;
    earned += part * pts;
  });
  const score = Math.round(earned / max * 1000) / 100, pending = !late && essays.length > 0;
  if (late) essays.forEach(x => x.points = 0);
  await Score.create({ userId: user.id, name: user.fullName, className: user.className, role: user.role, quizId: e.id, quizTitle: e.title, score, correctCount: correct, totalCount: total, durationSec: sec, essays, earned, max, pending });
  return { score, correct, total, late, pending };
});
route('post', '/scores/:sid/grade', 'teacher', async ({ params, body, user }) => {
  const r = await Score.findById(params.sid) || fail(404, 'Không tìm thấy bài');
  if (!mine(await findExam(r.quizId), user)) fail(403, 'Đây là đề của giáo viên khác');
  const essays = r.essays.map((x, i) => ({ ...x, points: Math.min(x.max, Math.max(0, +body.points?.[i] || 0)) }));
  r.set({ essays, pending: false, score: Math.round((r.earned + essays.reduce((a, x) => a + x.points, 0)) / r.max * 1000) / 100 });
  await r.save(); return {};
});
mongoose.connect(MONGODB_URI).then(() => app.listen(PORT, () => console.log('http://localhost:' + PORT)))
  .catch(e => { console.error('Không kết nối được MongoDB Atlas:', e.message, '- kiểm tra mật khẩu trong MONGODB_URI và mục Network Access trên Atlas'); process.exit(1); });
