# WordQuiz API (Node.js + Express + MongoDB Atlas)

## Các file trong gói
- `server.js`: Máy chủ API xử lý bảng xếp hạng (`/api/scores`) và danh sách đề thi (`/api/exams`).
- `package.json`: Khai báo thư viện (`express`, `mongoose`, `cors`, `dotenv`).

## Cách triển khai lên Render Web Service
1. Đẩy các file này lên một repository GitHub riêng (ví dụ `wordquiz-api`).
2. Trên Render, chọn **New -> Web Service** và kết nối tới repository vừa tạo.
3. Cấu hình:
   - **Build Command**: `npm install`
   - **Start Command**: `npm start`
4. Trong mục **Environment**, thêm biến:
   - Key: `MONGODB_URI`
   - Value: Chuỗi kết nối MongoDB Atlas (thay `<db_password>` bằng mật khẩu thật của user database, ví dụ `mongodb+srv://nguyenpc101010_db_user:MAT_KHAU@cluster0.uqdzwwi.mongodb.net/wordquiz?compressors=zlib`).
5. Trên MongoDB Atlas -> **Network Access**, cho phép IP kết nối (hoặc tạm thời `0.0.0.0/0` để test).
6. Sau khi deploy xong, copy link `https://ten-api.onrender.com` dán vào phần cấu hình API trên `index.html`.
