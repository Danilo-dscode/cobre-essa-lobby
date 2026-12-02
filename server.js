const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*', methods: ['GET','POST'] } });
app.use(express.json({ limit: '20kb' }));
app.use((req,res,next)=>{
  res.set('X-Content-Type-Options','nosniff');
  res.set('Access-Control-Allow-Origin','*');
  res.set('Access-Control-Allow-Headers','Content-Type, Authorization');
  res.set('Access-Control-Allow-Methods','GET, POST, OPTIONS');
  if(req.method==='OPTIONS') return res.sendStatus(204);
  next();
});
const authLimiter = rateLimit({windowMs:15*60*1000,max:20,standardHeaders:true,legacyHeaders:false});
const reportLimiter = rateLimit({windowMs:60*60*1000,max:5,standardHeaders:true,legacyHeaders:false,message:{ok:false,message:'Limite de denúncias atingido. Tente novamente mais tarde.'}});

const PORT = process.env.PORT || 3000;
const DATABASE_URL = process.env.DATABASE_URL;
const JWT_SECRET = process.env.JWT_SECRET;
if (!DATABASE_URL) console.error('ERRO: configure DATABASE_URL no Render.');
if (!JWT_SECRET) console.error('ERRO: configure JWT_SECRET no Render.');
const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: DATABASE_URL && !DATABASE_URL.includes('localhost') ? { rejectUnauthorized: false } : false,
  max: 10,
  idleTimeoutMillis: 30000
});

const players = new Map();
const pending = new Map();
const matches = new Map();
const resultReports = new Map();

function cleanUsername(value) { return String(value || '').trim(); }
function validUsername(name) { return /^[a-zA-Z0-9_]{3,14}$/.test(name); }
function makeToken(user) { return jwt.sign({ sub: user.id, username: user.username }, JWT_SECRET, { expiresIn: '30d' }); }
function auth(req,res,next) {
  const raw = String(req.headers.authorization || '');
  const token = raw.startsWith('Bearer ') ? raw.slice(7) : '';
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { res.status(401).json({ ok:false, message:'Entre na sua conta novamente.' }); }
}

app.get('/', (_req,res) => res.send('Cobre Essa! Lobby online.'));
app.get('/health', async (_req,res) => {
  try { await pool.query('SELECT 1'); res.json({ok:true, database:'connected', players:players.size}); }
  catch { res.status(503).json({ok:false,database:'disconnected'}); }
});

app.post('/api/auth/register', authLimiter, async (req,res) => {
  try {
    const username = cleanUsername(req.body?.username);
    const password = String(req.body?.password || '');
    if (!validUsername(username)) return res.status(400).json({ok:false,message:'Use um nome de 3 a 14 caracteres: letras, números ou _. '});
    if (password.length < 8 || password.length > 72) return res.status(400).json({ok:false,message:'A senha deve ter pelo menos 8 caracteres.'});
    const hash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      'INSERT INTO users (username, password_hash) VALUES ($1, $2) RETURNING id, username, wins, losses, matches_played',
      [username, hash]
    );
    const user = result.rows[0];
    res.status(201).json({ok:true,token:makeToken(user),user});
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ok:false,message:'Esse nome já está em uso. Escolha outro.'});
    console.error('register:',err); res.status(500).json({ok:false,message:'Não foi possível criar a conta agora.'});
  }
});

app.post('/api/auth/login', authLimiter, async (req,res) => {
  try {
    const username = cleanUsername(req.body?.username);
    const password = String(req.body?.password || '');
    const result = await pool.query('SELECT id, username, password_hash, wins, losses, matches_played FROM users WHERE lower(username)=lower($1)',[username]);
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(password,user.password_hash))) return res.status(401).json({ok:false,message:'Nome de usuário ou senha incorretos.'});
    res.json({ok:true,token:makeToken(user),user:{id:user.id,username:user.username,wins:user.wins,losses:user.losses,matches_played:user.matches_played}});
  } catch (err) { console.error('login:',err); res.status(500).json({ok:false,message:'Não foi possível entrar agora.'}); }
});

app.get('/api/auth/me', auth, async (req,res) => {
  try {
    const r = await pool.query('SELECT id, username, wins, losses, matches_played FROM users WHERE id=$1',[req.user.sub]);
    if (!r.rowCount) return res.status(401).json({ok:false,message:'Conta não encontrada.'});
    res.json({ok:true,user:r.rows[0]});
  } catch (err) { console.error('me:',err); res.status(500).json({ok:false}); }
});

// Denúncias de jogadores: armazenadas para análise administrativa.
app.post('/api/reports', auth, reportLimiter, async (req,res) => {
  try {
    const username = cleanUsername(req.body?.username);
    const reason = String(req.body?.reason || '');
    const details = String(req.body?.details || '').trim();
    const allowedReasons = new Set(['jogadas_impossiveis','resultado_suspeito','cartas_suspeitas','comportamento','outro']);
    if (!validUsername(username)) return res.status(400).json({ok:false,message:'Jogador informado é inválido.'});
    if (!allowedReasons.has(reason)) return res.status(400).json({ok:false,message:'Selecione um motivo válido para a denúncia.'});
    if (details.length > 500) return res.status(400).json({ok:false,message:'Os detalhes devem ter no máximo 500 caracteres.'});

    const target = await pool.query('SELECT id, username FROM users WHERE lower(username)=lower($1)',[username]);
    if (!target.rowCount) return res.status(404).json({ok:false,message:'Essa conta não foi encontrada.'});
    if (String(target.rows[0].id) === String(req.user.sub)) return res.status(400).json({ok:false,message:'Você não pode denunciar sua própria conta.'});

    const duplicate = await pool.query(
      `SELECT 1 FROM player_reports WHERE reporter_user_id=$1 AND reported_user_id=$2 AND created_at > NOW() - INTERVAL '24 hours' LIMIT 1`,
      [req.user.sub,target.rows[0].id]
    );
    if (duplicate.rowCount) return res.status(409).json({ok:false,message:'Você já enviou uma denúncia contra esse jogador nas últimas 24 horas.'});

    await pool.query(
      `INSERT INTO player_reports (reporter_user_id, reported_user_id, reason, details)
       VALUES ($1,$2,$3,$4)`,
      [req.user.sub,target.rows[0].id,reason,details || null]
    );
    res.status(201).json({ok:true,message:'Denúncia enviada. Obrigado por ajudar a manter o jogo justo.'});
  } catch (err) {
    console.error('report:',err);
    res.status(500).json({ok:false,message:'Não foi possível registrar a denúncia agora.'});
  }
});

app.get('/api/ranking', async (_req,res) => {
  try {
    const r = await pool.query(`SELECT id, username AS nome, wins AS vitorias, losses AS derrotas, matches_played AS partidas
      FROM users ORDER BY wins DESC, (wins-losses) DESC, username ASC LIMIT 100`);
    res.set('Cache-Control','no-store').json(r.rows);
  } catch (err) { console.error('ranking:',err); res.status(503).json({ok:false,message:'Ranking temporariamente indisponível.'}); }
});

function publish() {
  io.emit('players',[...players.entries()].map(([id,p])=>({id,nome:p.username,status:p.status})));
}
function clearMatch(a,b) {
  matches.delete(a); matches.delete(b); resultReports.delete(a); resultReports.delete(b);
  const pa=players.get(a), pb=players.get(b);
  if(pa) pa.status='livre'; if(pb) pb.status='livre'; publish();
}
async function settleResult(a,b) {
  const ra=resultReports.get(a), rb=resultReports.get(b);
  if (!ra || !rb) return;
  // Só contabiliza quando os dois clientes reportam resultados opostos.
  if (ra.won === rb.won) { clearMatch(a,b); return; }
  const winner = ra.won ? ra.userId : rb.userId;
  const loser = ra.won ? rb.userId : ra.userId;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('UPDATE users SET wins=wins+1, matches_played=matches_played+1 WHERE id=$1',[winner]);
    await client.query('UPDATE users SET losses=losses+1, matches_played=matches_played+1 WHERE id=$1',[loser]);
    await client.query('COMMIT');
    io.emit('ranking_updated');
  } catch (err) { await client.query('ROLLBACK'); console.error('settle result:',err); }
  finally { client.release(); clearMatch(a,b); }
}

io.use((socket,next)=>{
  try {
    const token=socket.handshake.auth?.token;
    const decoded=jwt.verify(String(token||''),JWT_SECRET);
    socket.user={id:decoded.sub,username:decoded.username}; next();
  } catch { next(new Error('Faça login para entrar no lobby.')); }
});

io.on('connection', socket => {
  socket.on('register', data => {
    const peerId=String(data?.peerId||'').slice(0,100);
    if(!peerId) return socket.disconnect(true);
    players.set(socket.id,{userId:socket.user.id,username:socket.user.username,peerId,status:'livre'});
    socket.emit('registered',{ok:true,username:socket.user.username}); publish();
  });
  socket.on('challenge', data => {
    const from=players.get(socket.id), toId=String(data?.to||''), to=players.get(toId);
    if(!from||!to||to.status!=='livre'||from.status!=='livre'||toId===socket.id) return socket.emit('challenge_result',{message:'Jogador indisponível.'});
    if(pending.has(toId)||pending.has(socket.id)) return socket.emit('challenge_result',{message:'Um dos jogadores já tem um convite pendente.'});
    pending.set(toId,{from:socket.id,to:toId,created:Date.now()});
    io.to(toId).emit('challenge',{from:socket.id,nome:from.username});
    socket.emit('challenge_result',{message:'Desafio enviado. Aguardando resposta.'});
  });
  socket.on('challenge_response', data => {
    const challenger=String(data?.from||''), invite=pending.get(socket.id);
    if(!invite||invite.from!==challenger) return;
    pending.delete(socket.id);
    const a=players.get(challenger), b=players.get(socket.id);
    if(!a||!b) return;
    if(!data.accept){io.to(challenger).emit('challenge_result',{message:b.username+' recusou o desafio.'});return;}
    a.status='ocupado'; b.status='ocupado'; matches.set(challenger,socket.id); matches.set(socket.id,challenger);
    io.to(challenger).emit('match',{role:'host',peerId:b.peerId});
    io.to(socket.id).emit('match',{role:'guest',peerId:a.peerId}); publish();
  });
  socket.on('report_result', data => {
    const other=matches.get(socket.id), me=players.get(socket.id);
    if(!other||!me||resultReports.has(socket.id)) return;
    resultReports.set(socket.id,{userId:me.userId,won:data?.won===true});
    settleResult(socket.id,other).catch(err=>console.error(err));
  });
  socket.on('match_finished',()=>{
    const other=matches.get(socket.id);
    if(other && resultReports.has(socket.id) && resultReports.has(other)) return;
    if(other) clearMatch(socket.id,other);
  });
  socket.on('disconnect',()=>{
    players.delete(socket.id);
    const other=matches.get(socket.id);
    if(other) clearMatch(socket.id,other);
    for(const [target,invite] of pending){if(target===socket.id||invite.from===socket.id){pending.delete(target);io.to(target).emit('challenge_result',{message:'O jogador saiu do lobby.'});}}
    publish();
  });
});

async function start() {
  if(!DATABASE_URL || !JWT_SECRET) throw new Error('Configure DATABASE_URL e JWT_SECRET nas variáveis de ambiente.');
  await pool.query(`CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    username VARCHAR(14) NOT NULL,
    password_hash TEXT NOT NULL,
    wins INTEGER NOT NULL DEFAULT 0 CHECK (wins >= 0),
    losses INTEGER NOT NULL DEFAULT 0 CHECK (losses >= 0),
    matches_played INTEGER NOT NULL DEFAULT 0 CHECK (matches_played >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await pool.query('CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower_unique ON users (lower(username))');
  await pool.query(`CREATE TABLE IF NOT EXISTS player_reports (
    id BIGSERIAL PRIMARY KEY,
    reporter_user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    reported_user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    reason VARCHAR(40) NOT NULL CHECK (reason IN ('jogadas_impossiveis','resultado_suspeito','cartas_suspeitas','comportamento','outro')),
    details VARCHAR(500),
    status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','reviewed','dismissed','actioned')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await pool.query('CREATE INDEX IF NOT EXISTS player_reports_created_at_idx ON player_reports (created_at DESC)');
  await pool.query('CREATE INDEX IF NOT EXISTS player_reports_target_idx ON player_reports (reported_user_id, created_at DESC)');
  server.listen(PORT,'0.0.0.0',()=>console.log(`Cobre Essa! server listening on ${PORT}`));
}
start().catch(err=>{console.error('Falha ao iniciar:',err);process.exit(1);});
