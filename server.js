require('dotenv').config();
const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();
app.use(express.json());

const users = [];

const requireAuth = (req, res, next) => {
    const authHeader = req.headers.authorization;
    
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ message: 'Нэвтрэх эрхгүй байна. Токен байхгүй.' });
    }

    const token = authHeader.split(' ')[1];

    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        req.user = decoded; 
        next();
    } catch (error) {
        return res.status(403).json({ message: 'Хүчингүй эсвэл хугацаа дууссан токен.' });
    }
};

app.post('/api/register', async (req, res) => {
    try {
        const { email, password, role = 'user' } = req.body;

        if (!email || !password) {
            return res.status(400).json({ message: 'Имэйл болон нууц үг оруулна уу.' });
        }
        if (password.length < 8) {
            return res.status(400).json({ message: 'Нууц үг 8-аас доошгүй тэмдэгт байх ёстой.' });
        }

        const existingUser = users.find(u => u.email === email);
        if (existingUser) {
            return res.status(400).json({ message: 'Бүртгэлтэй имэйл байна.' });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        const newUser = {
            id: users.length + 1,
            email,
            password: hashedPassword,
            role
        };

        users.push(newUser);
        
        console.log('Шинэ хэрэглэгч бүртгэгдлээ (Hash харах):', newUser);

        res.status(201).json({ 
            message: 'Амжилттай бүртгэгдлээ.',
            user: { id: newUser.id, email: newUser.email, role: newUser.role }
        });
    } catch (error) {
        res.status(500).json({ message: 'Серверийн алдаа гарлаа.' });
    }
});

app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({ message: 'Имэйл болон нууц үг оруулна уу.' });
        }

        const user = users.find(u => u.email === email);
        
        if (!user) {
            return res.status(401).json({ message: 'Имэйл эсвэл нууц үг буруу байна.' });
        }

        const isPasswordValid = await bcrypt.compare(password, user.password);
        if (!isPasswordValid) {
            return res.status(401).json({ message: 'Имэйл эсвэл нууц үг буруу байна.' });
        }

        const token = jwt.sign(
            { userId: user.id, role: user.role },
            process.env.JWT_SECRET,
            { expiresIn: '15m' }
        );

        res.status(200).json({
            message: 'Амжилттай нэвтэрлээ.',
            token
        });
    } catch (error) {
        res.status(500).json({ message: 'Серверийн алдаа гарлаа.' });
    }
});

app.get('/api/profile', requireAuth, (req, res) => {
    const user = users.find(u => u.id === req.user.userId);
    if (!user) {
        return res.status(404).json({ message: 'Хэрэглэгч олдсонгүй.' });
    }

    res.status(200).json({
        message: 'Профайл мэдээлэл амжилттай татагдлаа.',
        user: {
            id: user.id,
            email: user.email,
            role: user.role
        }
    });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Сервер http://localhost:${PORT} дээр ажиллаж байна...`);
});