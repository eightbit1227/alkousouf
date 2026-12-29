const path = require('path');
const crypto = require('crypto');
const express = require('express');
const dotenv = require('dotenv');
const cors = require('cors');
const mongoose = require('mongoose');
const bcrypt = require('bcrypt');
dotenv.config();

const connectDB = require('./db');

const app = express();

// ==========================
// MIDDLEWARE
// ==========================

app.use(express.json());
app.use(cors());
app.use(express.static(path.join(__dirname, 'public')));

// ==========================
// USER SCHEMA
// ==========================

const userSchema = new mongoose.Schema({
    name: {
        type: String,
        required: true,
        trim: true
    },
    email: {
        type: String,
        required: true,
        unique: true,
        lowercase: true,
        trim: true
    },
    password: {
        type: String,
        required: true
    },
    // الحسابات القديمة ليس لها هذا الحقل وتعتبر مؤكدة
    verified: Boolean,
    verifyTokenHash: String,
    verifyCodeHash: String,
    verifyCodeExpires: Date,
    verifyAttempts: Number,
    verifySentAt: Date,
    // الملف الشخصي
    fullName: { type: String, trim: true, maxlength: 80 },
    bio: { type: String, trim: true, maxlength: 300 },
    // يحذف MongoDB الحساب غير المؤكد بعد 24 ساعة
    unverifiedExpires: { type: Date, expires: 0 }
}, {
    timestamps: true
});

const User = mongoose.models.User ||
    mongoose.model('User', userSchema);

// ==========================
// CODE SCHEMA
// ==========================

const codeSchema = new mongoose.Schema({
    code: {
        type: String,
        required: true,
        unique: true,
        trim: true
    },
    used: {
        type: Boolean,
        default: false
    }
}, {
    timestamps: true
});

const Code = mongoose.models.Code ||
    mongoose.model('Code', codeSchema);

// ==========================
// PASSWORD RESET SCHEMA
// ==========================

const resetSchema = new mongoose.Schema({
    tokenHash: { type: String, required: true, unique: true },
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    codeHash: String,
    attempts: { type: Number, default: 0 },
    lastSentAt: Date,
    // يحذف MongoDB الطلب تلقائيًا بعد انتهاء مدته
    expiresAt: { type: Date, required: true, expires: 0 }
});

const Reset = mongoose.models.Reset ||
    mongoose.model('Reset', resetSchema);

// ==========================
// SESSION + SERVICE SCHEMAS
// ==========================

const sessionSchema = new mongoose.Schema({
    tokenHash: { type: String, required: true, unique: true },
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    expiresAt: { type: Date, required: true, expires: 0 }
});

const Session = mongoose.models.Session ||
    mongoose.model('Session', sessionSchema);

const CATEGORIES = ['تصميم', 'برمجة', 'كتابة وترجمة', 'تسويق', 'فيديو وصوت'];
const CURRENCIES = ['DZD', 'USD', 'EUR'];

const serviceSchema = new mongoose.Schema({
    seller: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    title: { type: String, required: true, trim: true, maxlength: 80 },
    category: { type: String, required: true, enum: CATEGORIES },
    price: { type: Number, required: true, min: 0.01, max: 100000000 },
    currency: { type: String, required: true, enum: CURRENCIES },
    desc: { type: String, required: true, trim: true, maxlength: 500 }
}, {
    timestamps: true
});

const Service = mongoose.models.Service ||
    mongoose.model('Service', serviceSchema);

// ==========================
// HELPERS
// ==========================

const sha256 = (value) =>
    crypto.createHash('sha256').update(value).digest('hex');

const maskEmail = (email) => {
    const [local, domain] = email.split('@');
    const shown = local.slice(0, Math.min(2, local.length - 1));
    return shown + '*'.repeat(local.length - shown.length) + '@' + domain;
};

// حد للمحاولات (في الذاكرة، يكفي لخادم واحد)
const hits = new Map();

const allow = (key, max, windowMs) => {
    const now = Date.now();
    let entry = hits.get(key);

    if (!entry || entry.resetAt <= now) {
        entry = { count: 0, resetAt: now + windowMs };
        hits.set(key, entry);
    }

    return ++entry.count <= max;
};

setInterval(() => {
    for (const [key, entry] of hits) {
        if (entry.resetAt <= Date.now()) hits.delete(key);
    }
}, 60 * 1000).unref();

const tooMany = (res) => res.status(429).json({
    message: 'محاولات كثيرة، حاول لاحقًا'
});

const limit = (name, max) => (req, res, next) =>
    allow(name + ':' + req.ip, max, 15 * 60 * 1000) ? next() : tooMany(res);

// ==========================
// SESSIONS
// ==========================

const SESSION_MS = 7 * 24 * 60 * 60 * 1000;

const cookieOptions = () => ({
    httpOnly: true,
    sameSite: 'strict',
    secure: process.env.NODE_ENV === 'production',
    path: '/'
});

const readToken = (req) => {
    const match = /(?:^|;\s*)session=([a-f0-9]{64})/.exec(req.headers.cookie || '');
    return match ? match[1] : null;
};

async function createSession(res, userId) {
    const token = crypto.randomBytes(32).toString('hex');

    await Session.create({
        tokenHash: sha256(token),
        userId,
        expiresAt: new Date(Date.now() + SESSION_MS)
    });

    res.cookie('session', token, { ...cookieOptions(), maxAge: SESSION_MS });
}

async function requireAuth(req, res, next) {
    try {
        const token = readToken(req);
        const session = token && await Session.findOne({
            tokenHash: sha256(token),
            expiresAt: { $gt: new Date() }
        });
        const user = session && await User.findById(session.userId);

        if (!user) {
            return res.status(401).json({ message: 'سجّل الدخول أولًا' });
        }

        req.user = user;
        return next();
    } catch (error) {
        console.error('Auth error:', error.message);
        return res.status(500).json({ message: 'تعذّرت العملية' });
    }
}

// ==========================
// SEND CODE
// ==========================

async function sendEmail(to, code, subject) {
    const nodemailer = require('nodemailer');

    const transporter = nodemailer.createTransport({
        service: 'gmail',
        auth: {
            user: process.env.EMAIL_USER,
            pass: process.env.EMAIL_PASS
        }
    });

    await transporter.sendMail({
        from: 'الكسوف <' + process.env.EMAIL_USER + '>',
        to,
        subject,
        text: 'رمزك هو: ' + code + '\nصالح لمدة 10 دقائق.'
    });
}

async function deliverCode(user, code, subject = 'رمز استعادة كلمة السر') {
    // للتجربة فقط: يظهر الرمز في الطرفية بدل إرساله
    if (process.env.NODE_ENV === 'development') {
        console.log('Code (email): ' + code);
        return;
    }

    await sendEmail(user.email, code, subject);
}

// يرسل رمز تأكيد جديدًا ويرجع token خاصًا بهذا المتصفح
async function startVerification(user) {
    const token = crypto.randomBytes(32).toString('hex');

    await User.updateOne(
        { _id: user._id },
        { $set: { verifyTokenHash: sha256(token) } }
    );

    const sent = await sendVerifyCode(user, token);

    return { token, sent };
}

async function sendVerifyCode(user, token) {
    // رسالة واحدة كل دقيقة، و5 رسائل في الساعة
    if (user.verifySentAt && Date.now() - user.verifySentAt < 60 * 1000) {
        return false;
    }

    if (!allow('verify:' + user.email, 5, 60 * 60 * 1000)) {
        return false;
    }

    const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');

    try {
        await deliverCode(user, code, 'رمز تأكيد الحساب');
    } catch (error) {
        console.error('Verify email error:', error.message);
        return false;
    }

    await User.updateOne(
        { _id: user._id },
        {
            $set: {
                verifyCodeHash: sha256(user.email + code),
                verifyCodeExpires: new Date(Date.now() + 10 * 60 * 1000),
                verifyAttempts: 0,
                verifySentAt: new Date()
            }
        }
    );

    return true;
}

// ==========================
// SERVER CONFIGURATION
// ==========================

const PORT = process.env.PORT || 5000;

// ==========================
// HOME ROUTE
// ==========================

app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ==========================
// REGISTER
// ==========================

app.post('/api/auth/register', limit('register', 10), async (req, res) => {
    try {
        const { name, email, password } = req.body;

        if (!name || !email || !password) {
            return res.status(400).json({
                message: 'جميع الخانات مطلوبة'
            });
        }

        if (
            typeof name !== 'string' ||
            typeof email !== 'string' ||
            typeof password !== 'string'
        ) {
            return res.status(400).json({
                message: 'مدخلات غير صالحة'
            });
        }

        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
            return res.status(400).json({
                message: 'البريد الإلكتروني غير صالح'
            });
        }

        if (password.length < 8) {
            return res.status(400).json({
                message: 'كلمة السر 8 أحرف على الأقل'
            });
        }

        const normalizedName = name.trim();

        if (!normalizedName || normalizedName.includes('@')) {
            return res.status(400).json({
                message: 'اسم المستخدم غير صالح'
            });
        }

        const normalizedEmail = email.trim().toLowerCase();

        // تسجيل لم يؤكد بعد بنفس الإيميل يستبدل بالجديد
        await User.deleteMany({ email: normalizedEmail, verified: false });

        const existingUser = await User.findOne({
            $or: [
                { email: normalizedEmail },
                { name: normalizedName }
            ]
        });

        if (existingUser) {
            return res.status(409).json({
                message: 'البريد أو اسم المستخدم مستعمل'
            });
        }

        const hashedPassword = await bcrypt.hash(password, 12);

        const user = await User.create({
            name: normalizedName,
            email: normalizedEmail,
            password: hashedPassword,
            verified: false,
            unverifiedExpires: new Date(Date.now() + 24 * 60 * 60 * 1000)
        });

        const { token, sent } = await startVerification(user);

        return res.status(201).json({
            message: sent
                ? 'أرسلنا رمز التأكيد إلى بريدك'
                : 'تعذّر إرسال الرمز، اضغط إعادة الإرسال',
            needsVerify: true,
            token
        });

    } catch (error) {

        if (error.code === 11000) {
            return res.status(409).json({
                message: 'البريد أو اسم المستخدم مستعمل'
            });
        }

        console.error('Registration error:', error.message);

        return res.status(500).json({
            message: 'تعذّر إنشاء الحساب'
        });
    }
});

// ==========================
// LOGIN
// ==========================

app.post('/api/auth/login', limit('login', 20), async (req, res) => {
    try {
        const { identifier, password } = req.body;

        if (
            !identifier ||
            !password ||
            typeof identifier !== 'string' ||
            typeof password !== 'string'
        ) {
            return res.status(400).json({
                message: 'أدخل بيانات الدخول وكلمة السر'
            });
        }

        const value = identifier.trim();

        const user = await User.findOne(
            value.includes('@')
                ? { email: value.toLowerCase() }
                : { name: value }
        );

        if (!user) {
            return res.status(401).json({
                message: 'بيانات الدخول غير صحيحة'
            });
        }

        const passwordMatch = await bcrypt.compare(
            password,
            user.password
        );

        if (!passwordMatch) {
            return res.status(401).json({
                message: 'بيانات الدخول غير صحيحة'
            });
        }

        if (user.verified === false) {
            const { token, sent } = await startVerification(user);

            return res.status(403).json({
                message: sent
                    ? 'أكّد حسابك، أرسلنا رمزًا إلى بريدك'
                    : 'أكّد حسابك بالرمز، أو أعد إرساله بعد قليل',
                needsVerify: true,
                token
            });
        }

        await createSession(res, user._id);

        return res.status(200).json({
            message: 'تم تسجيل الدخول',
            user: {
                id: user._id,
                name: user.name,
                email: user.email
            }
        });

    } catch (error) {

        console.error('Login error:', error.message);

        return res.status(500).json({
            message: 'تعذّر تسجيل الدخول'
        });
    }
});

// ==========================
// VERIFY EMAIL
// ==========================

app.post('/api/auth/verify', limit('verify', 20), async (req, res) => {
    try {
        const { token, code } = req.body;

        if (typeof token !== 'string' || typeof code !== 'string') {
            return res.status(400).json({
                message: 'مدخلات غير صالحة'
            });
        }

        // 5 محاولات لكل رمز
        const user = await User.findOneAndUpdate(
            {
                verifyTokenHash: sha256(token),
                verifyCodeExpires: { $gt: new Date() },
                verifyAttempts: { $lt: 5 }
            },
            { $inc: { verifyAttempts: 1 } },
            { new: true }
        );

        if (!user || user.verifyCodeHash !== sha256(user.email + code.trim())) {
            return res.status(400).json({
                message: 'الرمز خاطئ أو انتهت صلاحيته'
            });
        }

        await User.updateOne(
            { _id: user._id },
            {
                $set: { verified: true },
                $unset: {
                    unverifiedExpires: 1,
                    verifyTokenHash: 1,
                    verifyCodeHash: 1,
                    verifyCodeExpires: 1,
                    verifyAttempts: 1,
                    verifySentAt: 1
                }
            }
        );

        return res.status(200).json({
            message: 'تم تأكيد الحساب، يمكنك تسجيل الدخول'
        });

    } catch (error) {

        console.error('Verify error:', error.message);

        return res.status(500).json({
            message: 'تعذّر تأكيد الحساب'
        });
    }
});

app.post('/api/auth/verify/resend', limit('resend', 10), async (req, res) => {
    try {
        const { token } = req.body;

        const user = typeof token === 'string'
            ? await User.findOne({ verifyTokenHash: sha256(token) })
            : null;

        if (!user) {
            return res.status(400).json({
                message: 'سجّل الدخول لطلب رمز جديد'
            });
        }

        if (!await sendVerifyCode(user, token)) {
            return res.status(429).json({
                message: 'تعذّر الإرسال، انتظر قليلًا ثم أعد المحاولة'
            });
        }

        return res.status(200).json({
            message: 'تم إرسال رمز جديد'
        });

    } catch (error) {

        console.error('Resend error:', error.message);

        return res.status(500).json({
            message: 'تعذّر إرسال الرمز'
        });
    }
});

// ==========================
// FORGOT PASSWORD: FIND ACCOUNT
// ==========================

app.post('/api/auth/forgot', limit('forgot', 10), async (req, res) => {
    try {
        const { identifier } = req.body;

        if (!identifier || typeof identifier !== 'string') {
            return res.status(400).json({
                message: 'أدخل اسم المستخدم أو البريد الإلكتروني'
            });
        }

        const value = identifier.trim();

        const user = await User.findOne(
            value.includes('@')
                ? { email: value.toLowerCase() }
                : { name: value }
        );

        if (!user || user.verified === false) {
            return res.status(404).json({
                message: 'لم نجد هذا الحساب'
            });
        }

        const token = crypto.randomBytes(32).toString('hex');

        await Reset.create({
            tokenHash: sha256(token),
            userId: user._id,
            expiresAt: new Date(Date.now() + 10 * 60 * 1000)
        });

        return res.status(200).json({
            token,
            email: maskEmail(user.email)
        });

    } catch (error) {

        console.error('Forgot password error:', error.message);

        return res.status(500).json({
            message: 'تعذّرت العملية'
        });
    }
});

// ==========================
// FORGOT PASSWORD: SEND CODE
// ==========================

app.post('/api/auth/forgot/send', limit('send', 10), async (req, res) => {
    try {
        const { token, method } = req.body;

        if (typeof token !== 'string' || method !== 'email') {
            return res.status(400).json({
                message: 'طلب غير صالح'
            });
        }

        const now = Date.now();

        // رسالة واحدة كل دقيقة لنفس الطلب
        const reset = await Reset.findOneAndUpdate(
            {
                tokenHash: sha256(token),
                expiresAt: { $gt: new Date(now) },
                $or: [
                    { lastSentAt: null },
                    { lastSentAt: { $lt: new Date(now - 60 * 1000) } }
                ]
            },
            { $set: { lastSentAt: new Date(now) } },
            { new: true }
        );

        if (!reset) {
            return res.status(429).json({
                message: 'انتظر دقيقة، أو ابدأ من جديد'
            });
        }

        const user = await User.findById(reset.userId);

        if (!user) {
            return res.status(400).json({
                message: 'طلب غير صالح'
            });
        }

        // 5 رموز في الساعة لكل حساب
        if (!allow('code:' + user._id, 5, 60 * 60 * 1000)) {
            return tooMany(res);
        }

        const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');

        await Reset.updateOne(
            { _id: reset._id },
            { $set: { codeHash: sha256(token + code) } }
        );

        try {
            await deliverCode(user, code);
        } catch (error) {
            console.error('Send code error:', error.message);

            await Reset.updateOne(
                { _id: reset._id },
                { $unset: { lastSentAt: 1 } }
            );

            return res.status(503).json({
                message: 'تعذّر إرسال الرمز'
            });
        }

        return res.status(200).json({
            message: 'تم إرسال الرمز'
        });

    } catch (error) {

        console.error('Send code error:', error.message);

        return res.status(500).json({
            message: 'تعذّر إرسال الرمز'
        });
    }
});

// ==========================
// FORGOT PASSWORD: RESET
// ==========================

app.post('/api/auth/forgot/reset', limit('reset', 20), async (req, res) => {
    try {
        const { token, code, password } = req.body;

        if (
            typeof token !== 'string' ||
            typeof code !== 'string' ||
            typeof password !== 'string'
        ) {
            return res.status(400).json({
                message: 'مدخلات غير صالحة'
            });
        }

        if (password.length < 8) {
            return res.status(400).json({
                message: 'كلمة السر 8 أحرف على الأقل'
            });
        }

        // 5 محاولات فقط لكل طلب
        const reset = await Reset.findOneAndUpdate(
            {
                tokenHash: sha256(token),
                expiresAt: { $gt: new Date() },
                attempts: { $lt: 5 }
            },
            { $inc: { attempts: 1 } },
            { new: true }
        );

        if (!reset || reset.codeHash !== sha256(token + code.trim())) {
            return res.status(400).json({
                message: 'الرمز خاطئ أو انتهت صلاحيته'
            });
        }

        const hashedPassword = await bcrypt.hash(password, 12);

        // الرمز يستعمل مرة واحدة
        const { deletedCount } = await Reset.deleteOne({ _id: reset._id });

        if (!deletedCount) {
            return res.status(400).json({
                message: 'الرمز مستعمل'
            });
        }

        await User.updateOne(
            { _id: reset.userId },
            { $set: { password: hashedPassword } }
        );

        await Reset.deleteMany({ userId: reset.userId });
        // تغيير كلمة السر يخرج كل الأجهزة
        await Session.deleteMany({ userId: reset.userId });

        return res.status(200).json({
            message: 'تم تغيير كلمة السر'
        });

    } catch (error) {

        console.error('Reset password error:', error.message);

        return res.status(500).json({
            message: 'تعذّر تغيير كلمة السر'
        });
    }
});

// ==========================
// LOGOUT / PROFILE / SERVICES
// ==========================

app.post('/api/auth/logout', async (req, res) => {
    try {
        const token = readToken(req);
        if (token) await Session.deleteOne({ tokenHash: sha256(token) });
        res.clearCookie('session', cookieOptions());
        return res.status(200).json({ message: 'تم الخروج' });
    } catch (error) {
        console.error('Logout error:', error.message);
        return res.status(500).json({ message: 'تعذّر الخروج' });
    }
});

const profile = (user) => ({
    name: user.name,
    fullName: user.fullName || '',
    bio: user.bio || ''
});

app.get('/api/me', requireAuth, (req, res) => res.json(profile(req.user)));

app.put('/api/me', requireAuth, async (req, res) => {
    try {
        const { fullName, bio } = req.body;

        if (typeof fullName !== 'string' || typeof bio !== 'string' ||
            fullName.length > 80 || bio.length > 300) {
            return res.status(400).json({ message: 'مدخلات غير صالحة' });
        }

        req.user.set({ fullName, bio });
        await req.user.save();

        return res.json({ message: 'تم الحفظ', ...profile(req.user) });
    } catch (error) {
        console.error('Profile error:', error.message);
        return res.status(500).json({ message: 'تعذّر الحفظ' });
    }
});

const publicService = (service, userId) => ({
    id: service._id,
    title: service.title,
    category: service.category,
    price: service.price,
    currency: service.currency,
    desc: service.desc,
    seller: service.seller?.name || '',
    mine: String(service.seller?._id) === String(userId)
});

app.get('/api/services', requireAuth, async (req, res) => {
    try {
        // خدماتي كلها، ومعها أحدث 100 خدمة للآخرين
        const [mine, others] = await Promise.all([
            Service.find({ seller: req.user._id }).sort({ createdAt: -1 }).populate('seller', 'name'),
            Service.find({ seller: { $ne: req.user._id } }).sort({ createdAt: -1 }).limit(100).populate('seller', 'name')
        ]);

        return res.json([...mine, ...others].map((s) => publicService(s, req.user._id)));
    } catch (error) {
        console.error('List services error:', error.message);
        return res.status(500).json({ message: 'تعذّر تحميل الخدمات' });
    }
});

app.post('/api/services', requireAuth, limit('service', 20), async (req, res) => {
    try {
        const { title, category, price, currency, desc } = req.body;

        if (typeof title !== 'string' || typeof desc !== 'string' ||
            typeof price !== 'number' ||
            !CATEGORIES.includes(category) || !CURRENCIES.includes(currency)) {
            return res.status(400).json({ message: 'مدخلات غير صالحة' });
        }

        const service = await Service.create({
            seller: req.user._id, title, category, price, currency, desc
        });
        service.seller = req.user;

        return res.status(201).json(publicService(service, req.user._id));
    } catch (error) {
        if (error.name === 'ValidationError') {
            return res.status(400).json({ message: 'مدخلات غير صالحة' });
        }
        console.error('Create service error:', error.message);
        return res.status(500).json({ message: 'تعذّر نشر الخدمة' });
    }
});

// ==========================
// VERIFY CODE
// ==========================

app.post('/api/codes', limit('codes', 20), async (req, res) => {
    try {
        const { code } = req.body;

        if (!code || typeof code !== 'string') {
            return res.status(400).json({
                message: 'Code is required'
            });
        }

        const normalizedCode = code.trim();

        const validCode = await Code.findOneAndUpdate(
            {
                code: normalizedCode,
                used: false
            },
            {
                $set: {
                    used: true
                }
            },
            {
                new: true
            }
        );

        if (!validCode) {
            return res.status(404).json({
                message: 'Invalid or already used code'
            });
        }

        return res.status(200).json({
            message: 'Code verified successfully',
            code: {
                id: validCode._id,
                code: validCode.code,
                used: validCode.used
            }
        });

    } catch (error) {

        console.error('Code verification error:', error.message);

        return res.status(500).json({
            message: 'Code verification failed'
        });
    }
});

// ==========================
// START SERVER
// ==========================

const startServer = async () => {
    try {

        await connectDB();

        app.listen(PORT, () => {
            console.log('Server running on port ' + PORT);
        });

    } catch (error) {

        console.error('Server startup failed:', error.message);

        process.exit(1);
    }
};

startServer();
