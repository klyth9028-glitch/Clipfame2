"use strict";
const express=require("express");
const http=require("http");
const path=require("path");
const helmet=require("helmet");
const bcrypt=require("bcryptjs");
const jwt=require("jsonwebtoken");
const {Pool}=require("pg");
const rateLimit=require("express-rate-limit");
const {Server}=require("socket.io");

const required=["DATABASE_URL","JWT_SECRET"];
for(const k of required) if(!process.env[k]) { console.error(`Missing env var ${k}`); process.exit(1); }
if(process.env.JWT_SECRET.length<32){console.error("JWT_SECRET must be at least 32 characters");process.exit(1)}
const pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.DATABASE_SSL==="false"?false:{rejectUnauthorized:false},max:10});
const app=express(),server=http.createServer(app);
const io=new Server(server,{maxHttpBufferSize:1e6});
app.disable("x-powered-by");
app.use(helmet({contentSecurityPolicy:{directives:{
  defaultSrc:["'self'"],scriptSrc:["'self'"],styleSrc:["'self'","'unsafe-inline'"],
  imgSrc:["'self'","data:"],connectSrc:["'self'","ws:","wss:"],fontSrc:["'self'"]
}}}));
app.use(express.json({limit:"20kb"}));
// Serve only the browser assets from the project root. This keeps the
// source files (server.js, package.json, etc.) from being exposed publicly.
app.get("/",(_req,res)=>res.sendFile(path.join(__dirname,"index.html")));
for (const asset of ["style.css","app.js","manifest.webmanifest","icon-192.png","icon-512.png"]) {
  app.get(`/${asset}`,( _req,res)=>res.sendFile(path.join(__dirname,asset)));
}
app.use("/api",rateLimit({windowMs:15*60*1000,limit:250,standardHeaders:true,legacyHeaders:false}));
const authLimit=rateLimit({windowMs:15*60*1000,limit:12,standardHeaders:true,legacyHeaders:false,message:{error:"Слишком много попыток. Попробуй позже."}});
const PORT=process.env.PORT||3000,JWT_SECRET=process.env.JWT_SECRET;
const clean=(v,n=120)=>typeof v==="string"?v.trim().slice(0,n):"";
const validUsername=s=>/^[\p{L}\p{N}_-]{3,24}$/u.test(s);
const validPassword=s=>typeof s==="string"&&s.length>=10&&s.length<=128;
const tokenFor=u=>jwt.sign({sub:u.id,username:u.username},JWT_SECRET,{expiresIn:"7d",issuer:"clipfame"});
function getToken(req){const h=req.headers.authorization||"";return h.startsWith("Bearer ")?h.slice(7):""}
async function userFromToken(token){try{const p=jwt.verify(token,JWT_SECRET,{issuer:"clipfame"});const r=await pool.query("SELECT id, username, display_name FROM users WHERE id=$1",[p.sub]);return r.rows[0]||null}catch{return null}}
async function requireAuth(req,res,next){const u=await userFromToken(getToken(req));if(!u)return res.status(401).json({error:"Нужно войти в аккаунт"});req.user=u;next()}
async function initDb(){
 await pool.query(`
 CREATE TABLE IF NOT EXISTS users(
  id BIGSERIAL PRIMARY KEY, username VARCHAR(24) UNIQUE NOT NULL,
  display_name VARCHAR(32) NOT NULL, bio VARCHAR(160) NOT NULL DEFAULT '',
  avatar_data TEXT NOT NULL DEFAULT '', password_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
 );
 CREATE TABLE IF NOT EXISTS chats(
  id BIGSERIAL PRIMARY KEY, title VARCHAR(60) NOT NULL,
  kind VARCHAR(10) NOT NULL CHECK(kind IN ('direct','group')),
  created_by BIGINT REFERENCES users(id), created_at TIMESTAMPTZ DEFAULT NOW()
 );
 CREATE TABLE IF NOT EXISTS chat_members(
  chat_id BIGINT REFERENCES chats(id) ON DELETE CASCADE,
  user_id BIGINT REFERENCES users(id) ON DELETE CASCADE,
  role VARCHAR(10) NOT NULL DEFAULT 'member',
  joined_at TIMESTAMPTZ DEFAULT NOW(),
  PRIMARY KEY(chat_id,user_id)
 );
 CREATE TABLE IF NOT EXISTS messages(
  id BIGSERIAL PRIMARY KEY, chat_id BIGINT REFERENCES chats(id) ON DELETE CASCADE,
  user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
  body VARCHAR(4000) NOT NULL, created_at TIMESTAMPTZ DEFAULT NOW()
 );
 CREATE INDEX IF NOT EXISTS messages_chat_id_id_idx ON messages(chat_id,id DESC);
 CREATE INDEX IF NOT EXISTS members_user_idx ON chat_members(user_id,chat_id);
 `);
 // Safe additive migrations for databases created by an earlier Clipfame version.
 await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS bio VARCHAR(160) NOT NULL DEFAULT ''");
 await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_data TEXT NOT NULL DEFAULT ''");
}
app.get("/health",async(_req,res)=>{try{await pool.query("SELECT 1");res.json({ok:true,db:true,app:"Clipfame"})}catch{res.status(503).json({ok:false,db:false})}});
app.post("/api/register",authLimit,async(req,res)=>{
 try{
  const username=clean(req.body.username,24).toLowerCase(),display=clean(req.body.displayName||req.body.username,32),password=req.body.password;
  if(!validUsername(username))return res.status(400).json({error:"Имя: 3–24 символа, буквы, цифры, _ или -"});
  if(!validPassword(password))return res.status(400).json({error:"Пароль должен содержать минимум 10 символов"});
  const hash=await bcrypt.hash(password,12);
  const r=await pool.query("INSERT INTO users(username,display_name,password_hash) VALUES($1,$2,$3) RETURNING id,username,display_name",[username,display||username,hash]);
  const u=r.rows[0];res.status(201).json({token:tokenFor(u),user:u});
 }catch(e){if(e.code==="23505")return res.status(409).json({error:"Это имя уже занято"});console.error(e);res.status(500).json({error:"Не удалось создать аккаунт"})}
});
app.post("/api/login",authLimit,async(req,res)=>{
 try{
  const username=clean(req.body.username,24).toLowerCase(),password=req.body.password;
  const r=await pool.query("SELECT id,username,display_name,password_hash FROM users WHERE username=$1",[username]);
  const u=r.rows[0];
  if(!u||!await bcrypt.compare(String(password||""),u.password_hash))return res.status(401).json({error:"Неверное имя или пароль"});
  res.json({token:tokenFor(u),user:{id:u.id,username:u.username,display_name:u.display_name}});
 }catch(e){console.error(e);res.status(500).json({error:"Ошибка входа"})}
});
app.get("/api/me",requireAuth,(req,res)=>res.json({user:req.user}));

app.get("/api/profile",requireAuth,async(req,res)=>{
 const r=await pool.query("SELECT id,username,display_name,bio,avatar_data,created_at FROM users WHERE id=$1",[req.user.id]);
 res.json({user:r.rows[0]});
});
app.patch("/api/profile",requireAuth,async(req,res)=>{
 const username=clean(req.body.username,24).toLowerCase();
 const display=clean(req.body.displayName,32);
 const bio=clean(req.body.bio,160);
 const avatar=typeof req.body.avatarData==="string"?req.body.avatarData:"";
 if(!validUsername(username))return res.status(400).json({error:"Юзернейм: 3–24 символа, буквы, цифры, _ или -"});
 if(display.length<1)return res.status(400).json({error:"Укажи имя профиля"});
 if(avatar && (!/^data:image\\/(png|jpeg|webp);base64,/.test(avatar)||avatar.length>750000))
  return res.status(400).json({error:"Аватар должен быть PNG, JPEG или WebP не больше примерно 500 КБ"});
 try{
  const r=await pool.query("UPDATE users SET username=$1,display_name=$2,bio=$3,avatar_data=$4 WHERE id=$5 RETURNING id,username,display_name,bio,avatar_data,created_at",
   [username,display,bio,avatar,req.user.id]);
  res.json({user:r.rows[0]});
 }catch(e){if(e.code==="23505")return res.status(409).json({error:"Этот юзернейм уже занят"});console.error(e);res.status(500).json({error:"Не удалось сохранить профиль"})}
});
app.get("/api/users",requireAuth,async(req,res)=>{
 const q=clean(req.query.q,24).toLowerCase();if(q.length<2)return res.json({users:[]});
 const r=await pool.query("SELECT id,username,display_name,bio,avatar_data FROM users WHERE username ILIKE $1 AND id<>$2 ORDER BY username LIMIT 20",[q+"%",req.user.id]);
 res.json({users:r.rows});
});
app.get("/api/chats",requireAuth,async(req,res)=>{
 const r=await pool.query(`SELECT c.id,c.title,c.kind,
  (SELECT m.body FROM messages m WHERE m.chat_id=c.id ORDER BY m.id DESC LIMIT 1) last_message,
  (SELECT m.created_at FROM messages m WHERE m.chat_id=c.id ORDER BY m.id DESC LIMIT 1) last_at,
  (SELECT u.username FROM chat_members cm JOIN users u ON u.id=cm.user_id WHERE cm.chat_id=c.id AND cm.user_id<>$1 ORDER BY u.username LIMIT 1) peer,
  (SELECT u.display_name FROM chat_members cm JOIN users u ON u.id=cm.user_id WHERE cm.chat_id=c.id AND cm.user_id<>$1 ORDER BY u.username LIMIT 1) peer_name,
  (SELECT u.avatar_data FROM chat_members cm JOIN users u ON u.id=cm.user_id WHERE cm.chat_id=c.id AND cm.user_id<>$1 ORDER BY u.username LIMIT 1) peer_avatar
  FROM chats c JOIN chat_members mine ON mine.chat_id=c.id AND mine.user_id=$1
  ORDER BY COALESCE((SELECT MAX(created_at) FROM messages WHERE chat_id=c.id),c.created_at) DESC`,[req.user.id]);
 res.json({chats:r.rows});
});
app.post("/api/chats/direct",requireAuth,async(req,res)=>{
 const username=clean(req.body.username,24).toLowerCase();
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const peer=(await client.query("SELECT id,username FROM users WHERE username=$1",[username])).rows[0];
  if(!peer||String(peer.id)===String(req.user.id)){await client.query("ROLLBACK");return res.status(404).json({error:"Пользователь не найден"})}
  let c=(await client.query(`SELECT c.id FROM chats c
    JOIN chat_members a ON a.chat_id=c.id AND a.user_id=$1
    JOIN chat_members b ON b.chat_id=c.id AND b.user_id=$2
    WHERE c.kind='direct' AND (SELECT COUNT(*) FROM chat_members x WHERE x.chat_id=c.id)=2 LIMIT 1`,[req.user.id,peer.id])).rows[0];
  if(!c){
   const cr=await client.query("INSERT INTO chats(title,kind,created_by) VALUES($1,'direct',$2) RETURNING id",[peer.username,req.user.id]);c=cr.rows[0];
   await client.query("INSERT INTO chat_members(chat_id,user_id,role) VALUES($1,$2,'owner'),($1,$3,'member')",[c.id,req.user.id,peer.id]);
  }
  await client.query("COMMIT");res.json({chatId:c.id});
 }catch(e){await client.query("ROLLBACK");console.error(e);res.status(500).json({error:"Не удалось открыть диалог"})}finally{client.release()}
});
app.post("/api/chats/group",requireAuth,async(req,res)=>{
 const title=clean(req.body.title,60),members=Array.isArray(req.body.members)?req.body.members.slice(0,30):[];
 if(title.length<2)return res.status(400).json({error:"Название группы слишком короткое"});
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const cr=await client.query("INSERT INTO chats(title,kind,created_by) VALUES($1,'group',$2) RETURNING id",[title,req.user.id]);const id=cr.rows[0].id;
  const ids=[...new Set([String(req.user.id),...members.map(String)])];
  for(const uid of ids){const exists=await client.query("SELECT id FROM users WHERE id=$1",[uid]);if(exists.rowCount)await client.query("INSERT INTO chat_members(chat_id,user_id,role) VALUES($1,$2,$3) ON CONFLICT DO NOTHING",[id,uid,String(uid)===String(req.user.id)?"owner":"member"])}
  await client.query("COMMIT");res.status(201).json({chatId:id});
 }catch(e){await client.query("ROLLBACK");console.error(e);res.status(500).json({error:"Не удалось создать группу"})}finally{client.release()}
});
app.get("/api/chats/:id/messages",requireAuth,async(req,res)=>{
 const id=req.params.id,member=await pool.query("SELECT 1 FROM chat_members WHERE chat_id=$1 AND user_id=$2",[id,req.user.id]);
 if(!member.rowCount)return res.status(403).json({error:"Нет доступа к этому чату"});
 const before=Number(req.query.before)||Number.MAX_SAFE_INTEGER;
 const r=await pool.query(`SELECT m.id,m.body,m.created_at,u.username,u.display_name,u.avatar_data
  FROM messages m LEFT JOIN users u ON u.id=m.user_id
  WHERE m.chat_id=$1 AND m.id<$2 ORDER BY m.id DESC LIMIT 60`,[id,before]);
 res.json({messages:r.rows.reverse()});
});
app.post("/api/logout",(_req,res)=>res.json({ok:true})); // Client removes its token.

const online=new Map();
io.use(async(socket,next)=>{
 const token=socket.handshake.auth?.token;
 const user=await userFromToken(token||"");if(!user)return next(new Error("unauthorized"));
 socket.user=user;next();
});
io.on("connection",socket=>{
 const uid=String(socket.user.id);
 if(!online.has(uid))online.set(uid,new Set());online.get(uid).add(socket.id);
 const presence=()=>io.emit("presence",[...online.keys()]);
 presence();
 socket.on("join-chat",async chatId=>{
  const r=await pool.query("SELECT 1 FROM chat_members WHERE chat_id=$1 AND user_id=$2",[chatId,socket.user.id]);
  if(!r.rowCount)return;
  for(const room of socket.rooms)if(room.startsWith("chat:"))socket.leave(room);
  socket.join("chat:"+chatId);socket.data.chatId=String(chatId);
 });
 socket.on("send-message",async data=>{
  const chatId=String(data?.chatId||""),body=clean(data?.body,4000);
  if(!/^\d+$/.test(chatId)||!body)return;
  try{
   const member=await pool.query("SELECT 1 FROM chat_members WHERE chat_id=$1 AND user_id=$2",[chatId,socket.user.id]);if(!member.rowCount)return;
   const r=await pool.query(`INSERT INTO messages(chat_id,user_id,body) VALUES($1,$2,$3)
    RETURNING id,body,created_at`,[chatId,socket.user.id,body]);
   const full=await pool.query("SELECT avatar_data FROM users WHERE id=$1",[socket.user.id]);
   const msg={...r.rows[0],username:socket.user.username,display_name:socket.user.display_name,avatar_data:full.rows[0]?.avatar_data||""};
   io.to("chat:"+chatId).emit("new-message",msg);
  }catch(e){console.error(e);socket.emit("chat-error","Не удалось отправить сообщение")}
 });
 socket.on("typing",chatId=>{if(socket.data.chatId===String(chatId))socket.to("chat:"+chatId).emit("typing",{username:socket.user.username,chatId:String(chatId)})});
 socket.on("disconnect",()=>{const set=online.get(uid);if(set){set.delete(socket.id);if(!set.size)online.delete(uid)}presence()});
});
initDb().then(()=>server.listen(PORT,"0.0.0.0",()=>console.log("Clipfame secure server on "+PORT))).catch(e=>{console.error("DB init failed",e);process.exit(1)});
