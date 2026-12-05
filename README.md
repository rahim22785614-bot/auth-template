# Auth Template — Node.js + TypeScript

قالب Authentication قوي وجاهز، تقدر تنسخه في أي مشروع Node.js وتشتغل بيه على طول.
نفس الخريطة اللي اتفقنا عليها: TypeScript + Express، باسورد بـ Argon2id،
JWT قصير + Refresh Token بيتدوّر، OTP للإيميل، ونسيت الباسورد، وحماية من الهجوم.

> Built from the auth map Mohamed asked for on 2026-12-04, following the same
> patterns as saraha's own backend (`argon2`, JWT, Zod, Redis-ready).

## تشغيله في دقيقة

```bash
cp .env.example .env   # وغيّر الـ secrets قبل أي استخدام حقيقي
npm install
npm run dev            # http://localhost:3000
npm test               # 9 tests
npm run build && npm start
```

من غير Mongo ولا Redis: التخزين in-memory افتراضيًا، فبيشتغل فورًا.
لما تجهز للـ production بدّل الـ stores (شوف تحت).

## الـ Endpoints

| Method | Route | وصف |
|---|---|---|
| POST | `/api/auth/register` | تسجيل + بيبعت OTP (في الـ dev الكود بيظهر في الـ response والـ console) |
| POST | `/api/auth/verify-email` | تأكيد الإيميل بكود 6 أرقام (10 دقايق، 5 محاولات، إعادة إرسال بعد 60 ثانية) |
| POST | `/api/auth/resend-otp` | إعادة إرسال الكود |
| POST | `/api/auth/login` | دخول — Access Token 15 دقيقة + Refresh Token 7 أيام |
| POST | `/api/auth/refresh` | تدوير الـ Refresh Token (القديم بيموت) |
| POST | `/api/auth/logout` | إلغاء الـ Refresh Token |
| POST | `/api/auth/forgot-password` | بيرد نفس الرد سواء الإيميل موجود أو لأ |
| POST | `/api/auth/reset-password` | توكن مرة واحدة، 30 دقيقة، وبعدها كل الجلسات بتتلغي |
| GET | `/api/auth/me` | مثال على route محمية (Bearer token) |
| GET | `/api/auth/admin/ping` | مثال على route للأدمن بس (`requireRole("admin")`) |

## اللي جواه (وليه)

- **Argon2id** للباسورد — أقوى من bcrypt، ونفس اللي في saraha.
- **Access 15min + Refresh 7 days**: الـ Refresh بيتخزن hashed بس (SHA-256)،
  ومع كل استخدام بيتبدل بواحد جديد (rotation).
- **إعادة استخدام Refresh Token قديم = سرقة محتملة**: كل توكنات اليوزر بتتلغي فورًا.
- **قفل الحساب** بعد 5 محاولات دخول فاشلة (15 دقيقة) + Rate Limit على login والـ OTP.
- **Zod** لكل validation، و**Helmet** و**CORS** مضبوط.
- **مفيش باسورد أو توكن بيتسجل في الـ logs أبدًا**، والـ OTP والـ reset token
  بيتخزنوا hashed مش plain.
- **نسيت الباسورد** بيرد رد واحد في الحالتين، عشان محدش يعرف إيميلك مسجل ولا لأ.

## إزاي تنقله لمشروع حقيقي

كل التخزين ورا interfaces في `src/common/store.ts`:

- `UserStore` → نفّذها بـ Mongoose (نفس موديل اليوزر بتاع saraha).
- `OtpStore` / `RefreshTokenStore` / `ResetTokenStore` → نفّذها بـ Redis
  (نفس الـ Redis اللي في saraha، مع TTL بدل `expiresAt` اليدوي).
- `Mailer` في `src/common/mailer.ts` → نفّذها بـ Nodemailer
  (الـ ConsoleMailer الحالي بيطبع الكود في الـ terminal بس، للتجربة).
- وبعدين مرّرهم لـ `createApp({ users, otps, refreshTokens, resetTokens, mailer })`.

**مهم قبل الـ production:**
1. غيّر `JWT_ACCESS_SECRET` و`JWT_REFRESH_SECRET` في `.env` (32 حرف عشوائي على الأقل).
2. `CORS_ORIGIN` يبقى الدومين بتاعك بس، مش `*`.
3. `devOtp` و`devResetToken` مش بيتبعتوا أصلًا لما `NODE_ENV=production`.

## الملفات

```
src/
  config.ts            # كل الإعدادات من .env
  app.ts               # createApp() — الـ Express app والـ rate limits
  server.ts            # نقطة التشغيل
  auth/
    auth.routes.ts     # الـ routes + validation middleware
    auth.service.ts    # كل منطق الـ auth
    validation.ts      # Zod schemas (منها شروط الباسورد القوية)
  common/
    store.ts           # interfaces + in-memory stores
    tokens.ts          # إصدار والتحقق من الـ JWT
    security.ts        # Argon2 + SHA-256 + OTP
    middleware.ts      # authMiddleware + requireRole
    mailer.ts          # Mailer interface + ConsoleMailer
    errors.ts          # ApiError
tests/auth.test.ts     # 9 tests: التسجيل، التحقق، الدخول، التدوير، القفل، والـ reset
```

## جرّبه بسرعة (curl)

```bash
# 1. Register — خد devOtp من الرد
curl -X POST localhost:3000/api/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"name":"Mohamed","email":"mohamed@example.com","password":"Strong1!pass"}'

# 2. Verify
curl -X POST localhost:3000/api/auth/verify-email \
  -H 'Content-Type: application/json' \
  -d '{"email":"mohamed@example.com","code":"123456"}'

# 3. Login — خد accessToken
curl -X POST localhost:3000/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"mohamed@example.com","password":"Strong1!pass"}'

# 4. Protected route
curl localhost:3000/api/auth/me -H 'Authorization: Bearer <accessToken>'
```
