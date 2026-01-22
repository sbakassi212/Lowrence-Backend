require('dotenv').config();
const net = require('net');
const helmet = require('helmet');
const jwt = require('jsonwebtoken');
const express = require('express');
const cors = require('cors');
const mysql = require('mysql2');
const bcrypt = require('bcrypt');
const rateLimit = require('express-rate-limit');

const PORT_TCP = process.env.PORT_TCP || 1234;
const PORT_HTTP = process.env.PORT_HTTP || 3000;
const SALT_ROUNDS = 10;

// --- BDD ---
const db = mysql.createConnection({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASS,
    database: process.env.DB_NAME
});

db.connect(err => {
    if (err) console.error('Erreur MySQL:', err);
    else console.log('✅ BDD Sécurisée Connectée');
});

// --- GPS UTILS ---
function nmeaToDecimal(value, direction) {
    if (!value) return 0;
    let pointIndex = value.indexOf('.');
    if (pointIndex === -1) pointIndex = value.length;
    const degres = parseInt(value.substring(0, pointIndex - 2));
    const minutes = parseFloat(value.substring(pointIndex - 2));
    let decimal = degres + (minutes / 60);
    if (direction === 'S' || direction === 'W') decimal *= -1;
    return decimal;
}

let gpsData = { lat: 48.8566, lon: 2.3522, raw: "Secure Link...", date: new Date() };

// --- SERVER TCP ---
const tcpServer = net.createServer((socket) => {
    socket.on('data', (data) => {
        const trame = data.toString().trim();
        if (trame.startsWith('$GPGGA')) {
            const champs = trame.split(',');
            if (champs.length > 5 && champs[2] && champs[4]) {
                const lat = nmeaToDecimal(champs[2], champs[3]);
                const lon = nmeaToDecimal(champs[4], champs[5]);
                gpsData = { lat, lon, raw: trame, date: new Date() };
            }
        }
    });
});
tcpServer.listen(PORT_TCP, '0.0.0.0');

// --- SERVER HTTP ---
const app = express();
app.use(helmet());
app.use(cors());
app.use(express.json());


function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    // Le format est "Bearer LE_TOKEN_ICI"
    const token = authHeader && authHeader.split(' ')[1];

    if (token == null) return res.sendStatus(401); // Pas de token ? Dehors !

    jwt.verify(token, process.env.ACCESS_TOKEN_SECRET, (err, user) => {
        if (err) return res.sendStatus(403); // Token falsifié ? Interdit !
        req.user = user;
        next(); // C'est bon, on laisse passer
    });
}


// --- SÉCURITÉ : RATE LIMITING ---

// 1. Limiteur GLOBAL (Pour le GPS et le reste)
// On doit autoriser beaucoup de requêtes car le GPS ping toutes les secondes
// 1 req/sec * 60 sec * 15 min = 900 requêtes minimum. On met 3000 pour être large.
const globalLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 3000, // <--- AUGMENTÉ (sinon le GPS se fait bloquer)
    message: { success: false, message: "⛔ Trop de requêtes globales (Calmez-vous)" }, // JSON !
    standardHeaders: true,
    legacyHeaders: false,
});

// 2. Limiteur LOGIN (Strict)
// Lui on le garde strict car on ne se connecte pas toutes les secondes
const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 50, 
    message: { success: false, message: "⛔ Trop de tentatives de connexion !" },
    standardHeaders: true,
    legacyHeaders: false,
});

// Application des limiteurs
app.use(globalLimiter); // Appliqué partout (y compris GPS)
app.use('/api/login', authLimiter); // Appliqué en plus sur le login

// LOGIN (SÉCURISÉ)
app.post('/api/login', authLimiter, (req, res) => {
    const { email, mdp } = req.body;
    const sql = "SELECT * FROM User WHERE email = ?";
    
    db.query(sql, [email], (err, results) => {
        if (err) return res.status(500).json({ success: false, message: "Erreur serveur" });
        
        if (results.length > 0) {
            const user = results[0];
            bcrypt.compare(mdp, user.mdp, (err, isMatch) => {
                if (isMatch) {
                    // CRÉATION DU TOKEN JWT
                    const userPayload = { email: user.email, prenom: user.prenom };
                    const accessToken = jwt.sign(userPayload, process.env.ACCESS_TOKEN_SECRET, { expiresIn: '1h' });

                    // On envoie le token au client
                    res.json({ success: true, user: user.prenom, token: accessToken });
                } else {
                    res.status(401).json({ success: false, message: "Identifiants incorrects" });
                }
            });
        } else {
            res.status(401).json({ success: false, message: "Identifiants incorrects" });
        }
    });
});

// ROUTE REGISTER (Avec validation Sécurité)
app.post('/api/register', async (req, res) => {
    const { prenom, nom, email, mdp } = req.body;

    // 1. Validation Champs vides
    if(!prenom || !email || !mdp) {
        return res.status(400).json({ message: "Données incomplètes" });
    }

    // 2. Validation EMAIL (Côté Serveur)
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
        return res.status(400).json({ message: "Email invalide (Format incorrect)" });
    }

    // 3. Validation MOT DE PASSE (Côté Serveur)
    // Minimum 8 chars, 1 Majuscule, 1 Chiffre
    const passwordRegex = /^(?=.*[A-Z])(?=.*\d).{8,}$/;
    if (!passwordRegex.test(mdp)) {
        return res.status(400).json({ message: "Mot de passe trop faible (Min 8 chars, 1 Maj, 1 Chiffre)" });
    }

    try {
        const hash = await bcrypt.hash(mdp, 10); // 10 = Salt Rounds
        const sql = "INSERT INTO User (prenom, nom, email, mdp) VALUES (?, ?, ?, ?)";
        
        db.query(sql, [prenom, nom, email, hash], (err, result) => {
            if (err) return res.status(500).json({ success: false, message: "Erreur serveur ou Email déjà utilisé" });
            res.json({ success: true });
        });
    } catch (e) {
        res.status(500).json({ success: false, message: "Erreur chiffrement" });
    }
});

app.get('/api/gps', authenticateToken, (req, res) => {
    res.json(gpsData);
});

app.listen(PORT_HTTP, '0.0.0.0', () => {
    console.log(`✅ API Sécurisée sur le port ${PORT_HTTP}`);
});