const express = require('express');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Handle CORS preflight and simple OPTIONS responses for our API
app.options('/api/post', cors());
app.options('/api/posts', cors());

// Configurable paths for deployments
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const UPLOADS_DIR = process.env.UPLOADS_DIR || path.join(DATA_DIR, 'uploads');
const POSTS_FILE = process.env.POSTS_FILE || path.join(DATA_DIR, 'posts.json');

// Ensure directories exist
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(UPLOADS_DIR)) fs.mkdirSync(UPLOADS_DIR, { recursive: true });
if (!fs.existsSync(POSTS_FILE)) fs.writeFileSync(POSTS_FILE, '[]', 'utf8');

// Multer setup
const storage = multer.diskStorage({
	destination: (req, file, cb) => cb(null, UPLOADS_DIR),
	filename: (req, file, cb) => {
		const ext = path.extname(file.originalname);
		const name = `${Date.now()}-${Math.random().toString(36).slice(2,9)}${ext}`;
		cb(null, name);
	}
});
const upload = multer({ storage, limits: { fileSize: 20 * 1024 * 1024 } }); // 20MB

// API routes will be defined below

// Method Not Allowed handler for POST endpoint if wrong method used
app.all('/api/post', (req, res, next) => {
	if (req.method !== 'POST') {
		return res.status(405).json({ ok: false, error: 'Method Not Allowed. Use POST for /api/post' });
	}
	next();
});

// Serve static files (index.html, style.css) after API routes
app.use('/uploads', express.static(UPLOADS_DIR));
app.use('/', express.static(__dirname));

// --- Admin helpers and endpoints ---
const ADMIN_FILE = path.join(DATA_DIR, 'admin.json');
const crypto = require('crypto');

function readAdmin(){
	try{ return JSON.parse(fs.readFileSync(ADMIN_FILE,'utf8')); }catch(e){ return null; }
}
function writeAdmin(obj){ fs.writeFileSync(ADMIN_FILE, JSON.stringify(obj, null, 2), 'utf8'); }

function hashPassword(password, salt, iterations=100000){
	const s = salt || crypto.randomBytes(16).toString('hex');
	const hash = crypto.pbkdf2Sync(String(password), s, iterations, 64, 'sha512').toString('hex');
	return { salt: s, hash, iterations };
}

function parseCookies(req){
	const header = req.headers.cookie || '';
	return header.split(';').map(c=>c.trim()).filter(Boolean).reduce((acc,c)=>{ const [k,v]=c.split('='); acc[k]=v; return acc; }, {});
}

function requireAdmin(req,res){
	const admin = readAdmin();
	if (!admin || !admin.token) return false;
	const cookies = parseCookies(req);
	if (!cookies.aulac_admin) return false;
	return cookies.aulac_admin === admin.token;
}

// Signup: only allowed if no admin exists yet
app.post('/admin/signup', (req,res)=>{
	try{
		if (readAdmin()) return res.status(403).json({ ok:false, error: 'Admin already exists' });
		const { username='admin', password } = req.body || {};
		if (!password) return res.status(400).json({ ok:false, error: 'Password required' });
		const p = hashPassword(password);
		const token = crypto.randomBytes(24).toString('hex');
		const admin = { username: String(username).slice(0,80), salt: p.salt, hash: p.hash, iterations: p.iterations, token };
		writeAdmin(admin);
		// set cookie
		res.setHeader('Set-Cookie', `aulac_admin=${token}; HttpOnly; Path=/; Max-Age=${60*60*24*30}`);
		return res.json({ ok:true });
	}catch(e){ console.error(e); return res.status(500).json({ ok:false, error:'Signup failed' }); }
});

app.post('/admin/login', (req,res)=>{
	try{
		const admin = readAdmin();
		if (!admin) return res.status(404).json({ ok:false, error: 'No admin account' });
		const { password } = req.body || {};
		if (!password) return res.status(400).json({ ok:false, error: 'Password required' });
		const p = hashPassword(password, admin.salt, admin.iterations);
		if (p.hash !== admin.hash) return res.status(401).json({ ok:false, error: 'Invalid credentials' });
		// generate new token
		const token = crypto.randomBytes(24).toString('hex');
		admin.token = token; writeAdmin(admin);
		res.setHeader('Set-Cookie', `aulac_admin=${token}; HttpOnly; Path=/; Max-Age=${60*60*24*30}`);
		return res.json({ ok:true });
	}catch(e){ console.error(e); return res.status(500).json({ ok:false, error:'Login failed' }); }
});

app.post('/admin/logout', (req,res)=>{
	try{
		const admin = readAdmin();
		if (admin){ delete admin.token; writeAdmin(admin); }
		res.setHeader('Set-Cookie', `aulac_admin=; HttpOnly; Path=/; Max-Age=0`);
		return res.json({ ok:true });
	}catch(e){ return res.status(500).json({ ok:false }); }
});

app.get('/admin/check', (req,res)=>{
	try{ return res.json({ ok: requireAdmin(req) }); }catch(e){ return res.json({ ok:false }); }
});

// Read raw site (admin only)
app.get('/admin/site', (req,res)=>{
	if (!requireAdmin(req)) return res.status(403).json({ ok:false, error:'Forbidden' });
	try{ const txt = fs.readFileSync(path.join(__dirname,'index.html'),'utf8'); return res.json({ ok:true, content: txt }); }catch(e){ return res.status(500).json({ ok:false, error:'Read failed' }); }
});

// Save site edits (admin only). Makes a backup before writing.
app.post('/admin/save-site', express.json({ limit:'2mb' }), (req,res)=>{
	if (!requireAdmin(req)) return res.status(403).json({ ok:false, error:'Forbidden' });
	const content = req.body && req.body.content;
	if (typeof content !== 'string') return res.status(400).json({ ok:false, error:'No content' });
	try{
		const bak = path.join(DATA_DIR, `index.html.bak.${Date.now()}`);
		fs.copyFileSync(path.join(__dirname,'index.html'), bak);
		fs.writeFileSync(path.join(__dirname,'index.html'), content, 'utf8');
		return res.json({ ok:true });
	}catch(e){ console.error(e); return res.status(500).json({ ok:false, error:'Write failed' }); }
});

function readPosts() {
	try {
		return JSON.parse(fs.readFileSync(POSTS_FILE, 'utf8')) || [];
	} catch (e) {
		return [];
	}
}
function writePosts(posts) {
	fs.writeFileSync(POSTS_FILE, JSON.stringify(posts, null, 2), 'utf8');
}

app.get('/api/posts', (req, res) => {
	try {
		const topic = req.query.topic ? String(req.query.topic).trim() : null;
		let posts = readPosts();
		if (topic) {
			// filter posts by exact topic (case-insensitive)
			const t = topic.toLowerCase();
			posts = posts.filter(p => p.topic && String(p.topic).toLowerCase() === t);
		}
		posts.sort((a,b) => (b.ts || 0) - (a.ts || 0));
		res.json(posts.slice(0, 200));
	} catch (e) {
		res.status(500).json({ ok: false, error: 'Failed to read posts' });
	}
});

app.post('/api/post', upload.single('image'), (req, res) => {
	const { name = 'Anonymous', comment = '', topic = '' } = req.body;
	let image = null;
	if (req.file) image = `/uploads/${req.file.filename}`;

	const posts = readPosts();
	const post = {
		id: Date.now() + Math.floor(Math.random()*1000),
		name: String(name).slice(0,80),
		comment: String(comment).slice(0,2000),
		topic: String(topic).slice(0,80),
		image,
		ts: Date.now()
	};
	posts.push(post);
	writePosts(posts);

	res.json({ ok: true, post });
});

// Error handler middleware
app.use((err, req, res, next) => {
	console.error('Server error:', err && err.stack ? err.stack : err);
	if (err && err.code === 'LIMIT_FILE_SIZE') {
		return res.status(413).json({ ok: false, error: 'File too large (limit 20MB)' });
	}
	const message = err && err.message ? err.message : 'Internal server error';
	res.status(500).json({ ok: false, error: message });
});

app.listen(PORT, () => {
	console.log(`Imageboard server running on http://localhost:${PORT}`);
});

