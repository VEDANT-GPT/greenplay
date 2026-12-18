require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const fs = require("fs");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const dataDir = path.join(__dirname, "data");
fs.mkdirSync(dataDir, { recursive: true });
const db = new Database(path.join(dataDir, "greenplay.sqlite"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL,
 email TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin')),
 points INTEGER NOT NULL DEFAULT 100 CHECK(points >= 0),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 disabled INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS point_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id),
 amount INTEGER NOT NULL,
 reason TEXT NOT NULL,
 actor_id INTEGER REFERENCES users(id),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS quiz_answers (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id),
 question_key TEXT NOT NULL,
 correct INTEGER NOT NULL,
 points_awarded INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);
const count = db.prepare("SELECT COUNT(*) AS n FROM users WHERE role='admin'").get().n;
if (!count && process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD) {
  const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
  const info = db.prepare("INSERT INTO users(name,email,password_hash,role,points) VALUES(?,?,?,?,?)")
    .run("Administrator", process.env.ADMIN_EMAIL.trim().toLowerCase(), hash, "admin", 0);
  console.log("Initial admin account created for:", process.env.ADMIN_EMAIL);
} else if (!count) {
  console.warn("No admin exists. Set ADMIN_EMAIL and ADMIN_PASSWORD in .env, then restart.");
}

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: dataDir }),
  secret: process.env.SESSION_SECRET || "development-only-change-this-secret-before-deploying",
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "strict", secure: process.env.NODE_ENV === "production", maxAge: 1000*60*60*8 }
}));
app.use(express.static(path.join(__dirname, "public")));

const authLimiter = rateLimit({ windowMs: 15*60*1000, limit: 12, standardHeaders: true, legacyHeaders: false });
const cleanEmail = v => String(v || "").trim().toLowerCase();
const publicUser = u => ({ id:u.id, name:u.name, email:u.email, role:u.role, points:u.points, createdAt:u.created_at });
function requireAuth(req,res,next) {
  if (!req.session.userId) return res.status(401).json({error:"Please log in first."});
  const user = db.prepare("SELECT * FROM users WHERE id=?").get(req.session.userId);
  if (!user || user.disabled) { req.session.destroy(()=>{}); return res.status(401).json({error:"Account unavailable. Contact an administrator."}); }
  req.user = user; next();
}
function requireAdmin(req,res,next) {
  if (req.user.role !== "admin") return res.status(403).json({error:"Admin access required."});
  next();
}
app.get("/api/me", (req,res) => {
  if (!req.session.userId) return res.json({user:null});
  const u = db.prepare("SELECT * FROM users WHERE id=?").get(req.session.userId);
  if (!u || u.disabled) return res.json({user:null});
  res.json({user:publicUser(u)});
});
app.post("/api/signup", authLimiter, async (req,res) => {
  const name = String(req.body.name || "").trim();
  const email = cleanEmail(req.body.email);
  const password = String(req.body.password || "");
  if (name.length < 2 || name.length > 60) return res.status(400).json({error:"Name must be 2–60 characters."});
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 190) return res.status(400).json({error:"Enter a valid email address."});
  if (password.length < 10 || password.length > 72) return res.status(400).json({error:"Password must be 10–72 characters."});
  if (db.prepare("SELECT id FROM users WHERE email=?").get(email)) return res.status(409).json({error:"An account with this email already exists."});
  const hash = await bcrypt.hash(password, 12);
  try {
    const info = db.prepare("INSERT INTO users(name,email,password_hash,points) VALUES(?,?,?,100)").run(name,email,hash);
    db.prepare("INSERT INTO point_events(user_id,amount,reason) VALUES(?,?,?)").run(info.lastInsertRowid,100,"Welcome points");
    req.session.userId = info.lastInsertRowid;
    const u = db.prepare("SELECT * FROM users WHERE id=?").get(info.lastInsertRowid);
    res.status(201).json({user:publicUser(u)});
  } catch(e) { res.status(500).json({error:"Could not create account."}); }
});
app.post("/api/login", authLimiter, async (req,res) => {
  const email = cleanEmail(req.body.email), password = String(req.body.password || "");
  const u = db.prepare("SELECT * FROM users WHERE email=?").get(email);
  if (!u || u.disabled || !(await bcrypt.compare(password,u.password_hash))) return res.status(401).json({error:"Email or password is incorrect."});
  req.session.regenerate(err => {
    if (err) return res.status(500).json({error:"Could not start session."});
    req.session.userId = u.id;
    res.json({user:publicUser(u)});
  });
});
app.post("/api/logout", requireAuth, (req,res) => req.session.destroy(()=>res.json({ok:true})));

const questions = [
 {key:"planet-red",q:"Which planet is known as the Red Planet?",a:["Venus","Mars","Jupiter","Mercury"],correct:1},
 {key:"plant-gas",q:"Which gas do plants absorb from the atmosphere?",a:["Oxygen","Carbon dioxide","Nitrogen","Hydrogen"],correct:1},
 {key:"hexagon",q:"How many sides does a hexagon have?",a:["Five","Six","Seven","Eight"],correct:1},
 {key:"ocean",q:"What is the largest ocean on Earth?",a:["Atlantic","Indian","Arctic","Pacific"],correct:3},
 {key:"computer",q:"Which part of a computer is often called its brain?",a:["Monitor","Keyboard","CPU","Mouse"],correct:2}
];
app.get("/api/quiz", requireAuth, (req,res) => {
 const q = questions[Math.floor(Math.random()*questions.length)];
 res.json({key:q.key,question:q.q,answers:q.a});
});
app.post("/api/quiz/answer", requireAuth, (req,res) => {
 const q = questions.find(x=>x.key===req.body.key);
 const choice = Number(req.body.choice);
 if (!q || !Number.isInteger(choice) || choice<0 || choice>=q.a.length) return res.status(400).json({error:"Invalid answer."});
 const already = db.prepare("SELECT id FROM quiz_answers WHERE user_id=? AND question_key=? AND date(created_at)=date('now')").get(req.user.id,q.key);
 if (already) return res.status(409).json({error:"You have already answered this challenge today."});
 const correct = choice===q.correct, award = correct?10:0;
 const tx = db.transaction(()=>{
  db.prepare("INSERT INTO quiz_answers(user_id,question_key,correct,points_awarded) VALUES(?,?,?,?)").run(req.user.id,q.key,correct?1:0,award);
  if(award){db.prepare("UPDATE users SET points=points+? WHERE id=?").run(award,req.user.id);db.prepare("INSERT INTO point_events(user_id,amount,reason) VALUES(?,?,?)").run(req.user.id,award,"Correct quiz answer");}
 });
 tx();
 const fresh = db.prepare("SELECT * FROM users WHERE id=?").get(req.user.id);
 res.json({correct,correctAnswer:q.a[q.correct],awarded:award,user:publicUser(fresh)});
});
app.get("/api/history", requireAuth, (req,res) => {
 const rows = db.prepare("SELECT amount,reason,created_at FROM point_events WHERE user_id=? ORDER BY id DESC LIMIT 12").all(req.user.id);
 res.json({events:rows});
});

// Admin endpoints: all require an authenticated admin session.
app.get("/api/admin/summary", requireAuth, requireAdmin, (req,res) => {
 const users = db.prepare("SELECT COUNT(*) n FROM users WHERE role='user'").get().n;
 const points = db.prepare("SELECT COALESCE(SUM(points),0) n FROM users WHERE role='user'").get().n;
 const answers = db.prepare("SELECT COUNT(*) n FROM quiz_answers").get().n;
 res.json({users,points,answers});
});
app.get("/api/admin/users", requireAuth, requireAdmin, (req,res) => {
 const rows = db.prepare("SELECT id,name,email,role,points,disabled,created_at FROM users ORDER BY id DESC LIMIT 200").all();
 res.json({users:rows});
});
app.post("/api/admin/points", requireAuth, requireAdmin, (req,res) => {
 const userId = Number(req.body.userId), amount = Number(req.body.amount), reason = String(req.body.reason||"").trim().slice(0,120);
 if(!Number.isInteger(userId)||!Number.isInteger(amount)||amount===0||Math.abs(amount)>5000||reason.length<3) return res.status(400).json({error:"Enter a valid user, points amount (max ±5000), and reason."});
 const target = db.prepare("SELECT * FROM users WHERE id=? AND role='user'").get(userId);
 if(!target) return res.status(404).json({error:"User not found."});
 if(target.points+amount<0) return res.status(400).json({error:"Points cannot go below zero."});
 const tx=db.transaction(()=>{
  db.prepare("UPDATE users SET points=points+? WHERE id=?").run(amount,userId);
  db.prepare("INSERT INTO point_events(user_id,amount,reason,actor_id) VALUES(?,?,?,?)").run(userId,amount,"Admin adjustment: "+reason,req.user.id);
 });
 tx();res.json({ok:true});
});
app.post("/api/admin/user-status", requireAuth, requireAdmin, (req,res) => {
 const userId=Number(req.body.userId), disabled=Boolean(req.body.disabled);
 if(!Number.isInteger(userId)||userId===req.user.id) return res.status(400).json({error:"Invalid user."});
 const info=db.prepare("UPDATE users SET disabled=? WHERE id=? AND role='user'").run(disabled?1:0,userId);
 if(!info.changes) return res.status(404).json({error:"User not found."});
 res.json({ok:true});
});

app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT,()=>console.log(`GreenPlay running at http://localhost:${PORT}`));
