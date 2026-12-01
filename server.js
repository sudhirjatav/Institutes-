require("dotenv").config();
const express = require("express"), http = require("http"), path = require("path"), fs = require("fs");
const mongoose = require("mongoose"), jwt = require("jsonwebtoken"), bcrypt = require("bcryptjs"), multer = require("multer");
const { Server } = require("socket.io");

const PORT = process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET || "change-me";
const MONGO = process.env.MONGO_URI || "mongodb://127.0.0.1:27017/ace";
const app = express(), server = http.createServer(app), io = new Server(server);
app.use(express.json());

const up = path.join(__dirname, "uploads");
fs.mkdirSync(up, { recursive: true });
const upload = multer({
  storage: multer.diskStorage({
    destination: up,
    filename: (q, f, cb) => cb(null, Date.now() + "-" + f.originalname.replace(/[^\w.\-]/g, "_")),
  }),
  limits: { fileSize: 15 * 1024 * 1024 },
});
app.use("/uploads", express.static(up));
app.use(express.static(path.join(__dirname, "public")));

/* ---------- models ---------- */
const S = mongoose.Schema;
const User = mongoose.model("User", new S({
  name: String, role: { type: String, enum: ["admin", "teacher", "student"] },
  user: { type: String, unique: true }, pass: String,
}));
const attSchema = new S({ date: String, sid: String, present: Boolean });
attSchema.index({ date: 1, sid: 1 }, { unique: true });
const Att = mongoose.model("Att", attSchema);
const Mark = mongoose.model("Mark", new S({ sid: String, sname: String, sub: String, ex: String, sc: Number, mx: Number, at: Date }));
const Note = mongoose.model("Note", new S({ title: String, sub: String, body: String, file: String, at: Date }));
const TT = mongoose.model("TT", new S({ grid: S.Types.Mixed }));
const Log = mongoose.model("Log", new S({ x: String, at: Date }));
const Chat = mongoose.model("Chat", new S({ uid: String, name: String, text: String, at: Date }));

/* ---------- helpers ---------- */
const wrap = f => (q, s, n) => Promise.resolve(f(q, s, n)).catch(n);
const pub = u => ({ id: u.id, name: u.name, role: u.role, user: u.user });
const bad = (s, m, c = 400) => s.status(c).json({ error: m });
const auth = (...roles) => (q, s, n) => {
  try { q.u = jwt.verify((q.headers.authorization || "").replace("Bearer ", ""), SECRET); }
  catch { return bad(s, "Please log in again", 401); }
  if (roles.length && !roles.includes(q.u.role)) return bad(s, "Not allowed", 403);
  n();
};
const log = async x => { await Log.create({ x, at: new Date() }); io.emit("update"); };

/* ---------- auth ---------- */
app.post("/api/login", wrap(async (q, s) => {
  const u = await User.findOne({ user: String(q.body.user || "").trim().toLowerCase() });
  if (!u || !(await bcrypt.compare(String(q.body.pass || ""), u.pass))) return bad(s, "Wrong username or password");
  s.json({ token: jwt.sign({ id: u.id, role: u.role, name: u.name }, SECRET, { expiresIn: "30d" }), user: pub(u) });
}));
app.get("/api/whoami", auth(), wrap(async (q, s) => {
  const u = await User.findById(q.u.id);
  if (!u) return bad(s, "Please log in again", 401);
  s.json({ user: pub(u) });
}));

/* ---------- admin ---------- */
app.get("/api/users", auth("admin"), wrap(async (q, s) => s.json((await User.find().sort({ role: 1, name: 1 })).map(pub))));
app.post("/api/users", auth("admin"), wrap(async (q, s) => {
  const { name, role, user, pass } = q.body;
  if (!name || !user || !pass || pass.length < 4) return bad(s, "Fill all fields (password min 4 characters)");
  if (!["student", "teacher"].includes(role)) return bad(s, "Role must be student or teacher");
  const un = String(user).trim().toLowerCase();
  if (await User.findOne({ user: un })) return bad(s, "Username already taken");
  const u = await User.create({ name: String(name).trim(), role, user: un, pass: await bcrypt.hash(String(pass), 10) });
  await log(`Account created: ${u.name} (${role})`);
  s.json(pub(u));
}));
app.delete("/api/users/:id", auth("admin"), wrap(async (q, s) => {
  const u = await User.findById(q.params.id);
  if (!u || u.role === "admin") return bad(s, "Cannot remove this user");
  await u.deleteOne();
  await log("Removed user " + u.name);
  s.json({ ok: true });
}));
app.get("/api/logs", auth("admin"), wrap(async (q, s) => s.json(await Log.find().sort({ at: -1 }).limit(60))));

/* ---------- teacher ---------- */
app.get("/api/students", auth("admin", "teacher"), wrap(async (q, s) =>
  s.json((await User.find({ role: "student" }).sort({ name: 1 })).map(pub))));

app.get("/api/attendance", auth("teacher"), wrap(async (q, s) => {
  const map = {};
  (await Att.find({ date: String(q.query.date) })).forEach(a => (map[a.sid] = a.present));
  s.json(map);
}));
app.post("/api/attendance", auth("teacher"), wrap(async (q, s) => {
  const { date, records } = q.body, ids = Object.keys(records || {});
  if (!date || !ids.length) return bad(s, "No attendance to save");
  await Att.bulkWrite(ids.map(sid => ({
    updateOne: { filter: { date, sid }, update: { $set: { present: !!records[sid] } }, upsert: true },
  })));
  await log(`Attendance marked, ${ids.filter(i => records[i]).length}/${ids.length} present`);
  s.json({ ok: true });
}));

app.get("/api/marks", auth("teacher"), wrap(async (q, s) => s.json(await Mark.find().sort({ at: -1 }).limit(30))));
app.post("/api/marks", auth("teacher"), wrap(async (q, s) => {
  const { sid, sub, ex, sc, mx } = q.body;
  const st = await User.findById(sid);
  if (!st || st.role !== "student" || !sub || sc === "" || sc == null) return bad(s, "Fill all fields");
  await Mark.create({ sid, sname: st.name, sub: String(sub).trim(), ex: String(ex || "").trim(), sc: +sc, mx: +mx || 100, at: new Date() });
  await log(`Results published: ${String(sub).trim()}`);
  s.json({ ok: true });
}));

app.get("/api/notes", auth(), wrap(async (q, s) => s.json(await Note.find().sort({ at: -1 }).limit(50))));
app.post("/api/notes", auth("teacher"), upload.single("file"), wrap(async (q, s) => {
  if (!q.body.title || !q.body.title.trim()) return bad(s, "Add a title");
  await Note.create({ title: q.body.title.trim(), sub: q.body.sub || "", body: q.body.body || "", file: q.file ? q.file.filename : "", at: new Date() });
  await log("Notes uploaded: " + q.body.title.trim());
  s.json({ ok: true });
}));

app.get("/api/timetable", auth(), wrap(async (q, s) => s.json(((await TT.findOne()) || {}).grid || {})));
app.put("/api/timetable", auth("teacher"), wrap(async (q, s) => {
  await TT.findOneAndUpdate({}, { grid: q.body.grid || {} }, { upsert: true });
  await log("Timetable updated");
  s.json({ ok: true });
}));

/* ---------- student ---------- */
app.get("/api/me", auth("student"), wrap(async (q, s) => {
  const a = await Att.find({ sid: q.u.id });
  const attPct = a.length ? Math.round((a.filter(x => x.present).length / a.length) * 100) : null;
  s.json({ attPct, marks: await Mark.find({ sid: q.u.id }).sort({ at: -1 }) });
}));
app.get("/api/updates", auth("student"), wrap(async (q, s) =>
  s.json(await Log.find({ x: /Results|Notes|Timetable/ }).sort({ at: -1 }).limit(5))));

/* ---------- chat ---------- */
app.get("/api/chat", auth(), wrap(async (q, s) => s.json((await Chat.find().sort({ at: -1 }).limit(100)).reverse())));
io.use((s, n) => {
  try { s.u = jwt.verify(s.handshake.auth.token, SECRET); n(); } catch { n(new Error("auth")); }
});
io.on("connection", s => s.on("chat", async t => {
  t = String(t || "").trim().slice(0, 500);
  if (!t) return;
  const m = await Chat.create({ uid: s.u.id, name: s.u.name, text: t, at: new Date() });
  io.emit("chat", { uid: m.uid, name: m.name, text: m.text });
}));

app.use((err, q, s, n) => { console.error(err); bad(s, "Server error", 500); });

/* ---------- start ---------- */
mongoose.connect(MONGO).then(async () => {
  if (!(await User.findOne({ role: "admin" }))) {
    await User.create({ name: "Admin", role: "admin", user: "admin", pass: await bcrypt.hash(process.env.ADMIN_PASS || "admin123", 10) });
    console.log("Admin created: username 'admin'");
  }
  server.listen(PORT, () => console.log("ACE running on port " + PORT));
}).catch(x => { console.error("MongoDB connection failed:", x.message); process.exit(1); });
