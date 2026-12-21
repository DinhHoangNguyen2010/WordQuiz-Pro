require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 3000;
const MONGODB_URI = process.env.MONGODB_URI;

app.use(cors());
app.use(express.json({ limit: '5mb' }));
const path = require('path');
app.use(express.static(__dirname));
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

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

// Schema Bảng xếp hạng chung
const scoreSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true, maxlength: 60 },
    className: { type: String, default: 'Khách', trim: true, maxlength: 40 },
    role: { type: String, default: 'guest', enum: ['guest', 'teacher'] },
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

// Schema Đề thi & khung giờ diễn ra
const examSchema = new mongoose.Schema(
  {
    id: { type: String, required: true, unique: true, trim: true },
    title: { type: String, required: true, trim: true },
    subject: { type: String, default: 'Hóa học 11', trim: true },
    startTime: { type: Date, default: null },
    endTime: { type: Date, default: null },
    durationMinutes: { type: Number, default: 45, min: 1 },
    questions: { type: Array, default: [] }
  },
  { timestamps: true }
);

const Score = mongoose.model('Score', scoreSchema);
const Exam = mongoose.model('Exam', examSchema);

app.get('/api/health', (req, res) => {
  res.json({ ok: true, status: 'WordQuiz API đang chạy' });
});

// Lấy bảng xếp hạng (có thể lọc theo ?quizId=...)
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
  } catch (err) {
    res.status(500).json({ error: 'Không tải được bảng xếp hạng' });
  }
});

// Lưu điểm mới lên MongoDB Atlas
app.post('/api/scores', async (req, res) => {
  try {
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

    if (!name || !String(name).trim() || !quizId || typeof score !== 'number') {
      return res.status(400).json({ error: 'Thiếu thông tin tên, mã đề hoặc điểm số' });
    }

    const created = await Score.create({
      name: String(name).trim().slice(0, 60),
      className: String(className || 'Khách').trim().slice(0, 40),
      role: role === 'teacher' ? 'teacher' : 'guest',
      quizId: String(quizId).trim(),
      quizTitle: String(quizTitle || '').trim(),
      score: Math.max(0, Number(score)),
      correctCount: Math.max(0, Number(correctCount || 0)),
      totalCount: Math.max(0, Number(totalCount || 0)),
      durationSec: Math.max(0, Number(durationSec || 0))
    });

    res.status(201).json({ score: created });
  } catch (err) {
    res.status(500).json({ error: 'Không lưu được điểm số' });
  }
});

// Lấy danh sách đề thi & thời gian diễn ra
app.get('/api/exams', async (req, res) => {
  try {
    const exams = await Exam.find().sort({ createdAt: -1 }).lean();
    res.json({ exams });
  } catch (err) {
    res.status(500).json({ error: 'Không tải được danh sách đề thi' });
  }
});

// Thầy cô tạo hoặc cập nhật đề thi & thời gian diễn ra
app.post('/api/exams', async (req, res) => {
  try {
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
        questions: Array.isArray(questions) ? questions : []
      },
      { upsert: true, new: true, setDefaultsOnInsert: true }
    );

    res.json({ exam: updated });
  } catch (err) {
    res.status(500).json({ error: 'Không lưu được đề thi' });
  }
});

app.listen(PORT, () => {
  console.log(`Server chạy tại cổng ${PORT}`);
});
