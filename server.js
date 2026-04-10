require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const session = require('express-session');
const bcrypt = require('bcrypt');
const path = require('path');

const app = express();

// Configurações
app.set('view engine', 'ejs');
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));
app.use(session({
    secret: process.env.SESSION_SECRET || 'segredo-surreal',
    resave: false,
    saveUninitialized: false
}));

// Conexão com MongoDB (Link virá do seu .env)
mongoose.connect(process.env.MONGO_URI)
    .then(() => console.log('🚀 Conectado ao Banco de Dados Surreal!'))
    .catch(err => console.error('Erro ao conectar:', err));

// Modelo de Usuário
const UserSchema = new mongoose.Schema({
    username: { type: String, unique: true, required: true },
    password: { type: String, required: true },
    role: { type: String, default: 'user' } // 'user' ou 'admin'
});
const User = mongoose.model('User', UserSchema);

// Middlewares de Proteção
const auth = (req, res, next) => {
    if (req.session.user) return next();
    res.redirect('/login');
};

const adminOnly = (req, res, next) => {
    if (req.session.user && req.session.user.role === 'admin') return next();
    res.status(403).send('Acesso negado! Apenas administradores podem entrar aqui.');
};

// --- ROTAS ---

app.get('/', auth, (req, res) => {
    res.render('index', { user: req.session.user });
});

app.get('/login', (req, res) => {
    res.render('login', { error: null });
});

app.post('/login', async (req, res) => {
    const { username, password } = req.body;
    const user = await User.findOne({ username });
    if (user && await bcrypt.compare(password, user.password)) {
        req.session.user = { id: user._id, username: user.username, role: user.role };
        return res.redirect('/');
    }
    res.render('login', { error: 'Usuário ou senha incorretos!' });
});

app.get('/logout', (req, res) => {
    req.session.destroy();
    res.redirect('/login');
});

// --- PAINEL ADMIN ---

app.get('/admin', adminOnly, async (req, res) => {
    const users = await User.find({});
    res.render('admin', { users, user: req.session.user });
});

app.post('/admin/create', adminOnly, async (req, res) => {
    const { username, password, role } = req.body;
    const hashedPass = await bcrypt.hash(password, 10);
    try {
        await User.create({ username, password: hashedPass, role });
        res.redirect('/admin');
    } catch (e) {
        res.send('Erro ao criar usuário. Talvez o nome já exista.');
    }
});

app.post('/admin/toggle-role', adminOnly, async (req, res) => {
    const { userId } = req.body;
    const user = await User.findById(userId);
    user.role = user.role === 'admin' ? 'user' : 'admin';
    await user.save();
    res.redirect('/admin');
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`✨ Site rodando na porta ${PORT}`));