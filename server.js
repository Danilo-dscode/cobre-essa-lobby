const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*', methods: ['GET','POST'] } });
app.use(express.json({ limit: '10kb' }));
// Libera o ranking para o site do jogo (GitHub Pages fica em outro endereço)
app.use((req,res,next) => {
  res.set({'Access-Control-Allow-Origin':'*','Access-Control-Allow-Methods':'GET,PUT,OPTIONS','Access-Control-Allow-Headers':'Content-Type'});
  if(req.method==='OPTIONS') return res.sendStatus(204);
  next();
});
const players = new Map();
const pending = new Map();
const matches = new Map();
// Ranking compartilhado em memória. Para persistência após reinícios, conecte um banco de dados.
const ranking = new Map();
app.get('/', (_req,res) => res.send('Cobre Essa! Lobby online.'));
app.get('/health', (_req,res) => res.json({ok:true, players:players.size, ranking:ranking.size}));
app.get('/ranking', (_req,res) => {
  const result = Object.fromEntries([...ranking.entries()].sort((a,b) => b[1].vitorias-a[1].vitorias));
  res.set('Cache-Control','no-store').json(result);
});
app.put('/ranking/:uid', (req,res) => {
  const uid=String(req.params.uid||'').replace(/[^a-zA-Z0-9_-]/g,'').slice(0,80);
  const nome=String(req.body?.nome||'').trim().replace(/[<>]/g,'').slice(0,14);
  const vitorias=Math.max(0,Math.min(1000000,Math.floor(Number(req.body?.vitorias)||0)));
  if(!uid || !nome) return res.status(400).json({ok:false,message:'Apelido e identificador são obrigatórios.'});
  const anterior=ranking.get(uid);
  ranking.set(uid,{nome,vitorias:Math.max(anterior?.vitorias||0,vitorias)});
  res.json({ok:true,...ranking.get(uid)});
});
function publish(){
  const list=[...players.entries()].map(([id,p])=>({id,nome:p.nome,status:p.status}));
  io.emit('players',list);
}
io.on('connection', socket => {
  socket.on('register', data => {
    const nome=String(data?.nome||'').trim().replace(/[<>]/g,'').slice(0,14);
    const peerId=String(data?.peerId||'').slice(0,100);
    if(!nome || !peerId) return socket.disconnect(true);
    players.set(socket.id,{nome,peerId,status:'livre'});
    socket.emit('registered',{ok:true}); publish();
  });
  socket.on('challenge', data => {
    const from=players.get(socket.id), toId=String(data?.to||''); const to=players.get(toId);
    if(!from || !to || to.status!=='livre' || from.status!=='livre' || toId===socket.id) return socket.emit('challenge_result',{message:'Jogador indisponível.'});
    if(pending.has(toId)||pending.has(socket.id)) return socket.emit('challenge_result',{message:'Um dos jogadores já tem um convite pendente.'});
    pending.set(toId,{from:socket.id,to:toId,created:Date.now()});
    io.to(toId).emit('challenge',{from:socket.id,nome:from.nome});
    socket.emit('challenge_result',{message:'Desafio enviado. Aguardando resposta.'});
  });
  socket.on('challenge_response', data => {
    const challenger=String(data?.from||''); const invite=pending.get(socket.id);
    if(!invite || invite.from!==challenger) return;
    pending.delete(socket.id);
    const a=players.get(challenger), b=players.get(socket.id);
    if(!a||!b) return;
    if(!data.accept){io.to(challenger).emit('challenge_result',{message:b.nome+' recusou o desafio.'});return;}
    a.status='ocupado'; b.status='ocupado'; matches.set(challenger,socket.id); matches.set(socket.id,challenger);
    io.to(challenger).emit('match',{role:'host',peerId:b.peerId});
    io.to(socket.id).emit('match',{role:'guest',peerId:a.peerId}); publish();
  });
  socket.on('match_finished',()=>{const other=matches.get(socket.id);matches.delete(socket.id);if(other)matches.delete(other);const p=players.get(socket.id);if(p)p.status='livre';const q=players.get(other);if(q)q.status='livre';publish();});
  socket.on('disconnect',()=>{
    players.delete(socket.id); const other=matches.get(socket.id); matches.delete(socket.id); if(other){matches.delete(other);const q=players.get(other);if(q)q.status='livre';}
    for(const [target,invite] of pending){if(target===socket.id||invite.from===socket.id){pending.delete(target);io.to(target).emit('challenge_result',{message:'O jogador saiu do lobby.'});}}
    publish();
  });
});
const port=process.env.PORT||3000;
server.listen(port,'0.0.0.0',()=>console.log(`Lobby listening on ${port}`));
