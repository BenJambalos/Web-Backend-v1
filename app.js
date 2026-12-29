import "./env.js";
import process from "node:process";
import crypto from "node:crypto";
import bcrypt from "bcryptjs";
import cookieParser from "cookie-parser";
import express from "express";
import { rateLimit } from "express-rate-limit";
import helmet from "helmet";
import { pool, withTransaction } from "./db.js";
import {
  assertSuperadminCreationAllowed,
  assertBfarAdminActivationAvailable,
  disableActiveBfarAdmins,
} from "./adminAccounts.js";
import { auditValuesEqual, formatAuditChanges } from "./auditDescriptions.js";
import { normalizeFarmCoordinates } from "./farmCoordinates.js";
import { sendPasswordResetEmail } from "./mail.js";
import { createPasswordResetUrl } from "./passwordResetUrl.js";
import { syncDeviceOfflineAlerts } from "./offlineAlerts.js";
import cors from "cors";

const allowedOrigins = (
  process.env.CORS_ORIGIN || "http://localhost:5173"
)
  .split(",")
  .map((origin) => origin.trim());

const app = express();
const COOKIE = "hyqual_session";
const TTL = 12 * 60 * 60 * 1000;
const SESSION_COOKIE_OPTIONS = {
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: process.env.NODE_ENV === "production" ? "none" : "lax",
  path: "/",
};
const PRESENCE_TIMEOUT_SECONDS = 90;
app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: "same-site" } }));
app.use(express.json({ limit: "1mb" }));
app.use(cookieParser());

app.use(cors({
  origin(origin, callback) {
    // Allow requests without an Origin header, such as health checks.
    if (!origin || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }

    return callback(new Error("Origin not allowed by CORS"));
  },
  credentials: true,
  methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"],
}));


function httpError(status, message) { const e = new Error(message); e.status = status; return e; }
function normalizePhone(value) {
  const input = String(value ?? "").trim();
  if (!input) return null;
  if (!/^\+?[\d ]+$/.test(input)) {
    throw httpError(400, "Enter a valid Philippine mobile number (09xx xxx xxxx).");
  }

  let digits = input.replace(/[ +]/g, "");
  if (digits.startsWith("63") && digits.length === 12) {
    digits = `0${digits.slice(2)}`;
  }
  if (!/^09\d{9}$/.test(digits)) {
    throw httpError(400, "Enter a valid Philippine mobile number (09xx xxx xxxx).");
  }

  return `${digits.slice(0, 4)} ${digits.slice(4, 7)} ${digits.slice(7)}`;
}
function hash(value) { return crypto.createHash("sha256").update(value).digest("hex"); }
function generateDeviceKey() { return `dk_${crypto.randomBytes(16).toString("hex")}`; }
function roleName(role) { return ({ farm_owner: "Farm Owner", admin: "BFAR Admin", super_admin: "Superadmin" })[role] || role; }
function statusName(status) { return ({ active: "Active", inactive: "Inactive", disabled: "Inactive", suspended: "Suspended", pending: "Pending", rejected: "Rejected", archived: "Archived" })[status] || status; }
function makeUser(account, profile) {
  return { ...profile, id: String(account.account_id), uid: String(account.account_id),
    accountId: account.account_id, email: profile.email, username: account.username,
    role: roleName(account.role), status: statusName(account.status), archived: account.status === "archived",
    lastSeen: account.last_seen || null };
}
function signSession(accountId, expiry) {
  const payload = `${accountId}.${expiry}`;
  const sig = crypto.createHmac("sha256", process.env.SESSION_SECRET || process.env.JWT_SECRET || "change-this-session-secret").update(payload).digest("hex");
  return `${payload}.${sig}`;
}
function readSession(token) {
  if (!token) return null;
  const [id, expiry, sig] = token.split(".");
  if (!id || !expiry || !sig || Number(expiry) < Date.now()) return null;
  const expected = crypto.createHmac("sha256", process.env.SESSION_SECRET || process.env.JWT_SECRET || "change-this-session-secret").update(`${id}.${expiry}`).digest("hex");
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  return Number(id);
}
async function requireAuth(req, res, next) {
  try {
    const id = readSession(req.cookies[COOKIE]);
    if (!id) throw httpError(401, "Authentication required.");
    const { rows } = await pool.query(`SELECT a.*, p.first_name, p.middle_name, p.last_name, p.email, p.phone,
      ad.street, ad.barangay, ad.city
      FROM accounts a LEFT JOIN user_profiles p ON p.account_id=a.account_id
      ${PROFILE_ADDRESS_JOIN} WHERE a.account_id=?`, [id]);
    if (!rows[0]) throw httpError(401, "Authentication required.");
    const row = rows[0];
    if (row.status !== "active") throw httpError(403, row.status === "pending" ? "Your account is still pending approval." : "This account is not active.");
    req.account = row;
    req.user = makeUser(row, { ...camelProfile(row), mobile: row.phone, role: roleName(row.role) });
    next();
  } catch (e) { next(e); }
}
function requireSuperadmin(req, res, next) {
  if (req.account?.role !== "super_admin") return next(httpError(403, "Superadmin access is required."));
  next();
}
function normalizeEmail(value) {
  if (typeof value !== "string" || !/^[A-Z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Z0-9!#$%&'*+/=?^_`{|}~-]+)*@(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,}$/i.test(value.trim())) {
    throw httpError(400, "Invalid email address.");
  }
  return value.trim().toLowerCase();
}
function camelProfile(row) {
  return {
    firstName: row.first_name,
    middleName: row.middle_name,
    lastName: row.last_name,
    email: row.email,
    phone: row.phone,
    street: row.street,
    barangay: row.barangay,
    city: row.city,
  };
}
const PROFILE_ADDRESS_JOIN = `LEFT JOIN (
  SELECT user_id, MAX(address_id) AS address_id
  FROM addresses
  GROUP BY user_id
) latest_address ON latest_address.user_id=p.user_id
LEFT JOIN addresses ad ON ad.address_id=latest_address.address_id`;
function getAddressInput(body) {
  const fields = ["street", "barangay", "city"];
  if (!fields.some((field) => body[field] !== undefined)) return null;

  const address = Object.fromEntries(fields.map((field) => [
    field,
    typeof body[field] === "string" ? body[field].trim() : "",
  ]));
  if (fields.every((field) => !address[field])) return address;
  if (fields.some((field) => !address[field])) {
    throw httpError(400, "Street, barangay, and city are all required to save an address.");
  }
  return address;
}
async function saveUserAddress(client, profileUserId, address) {
  if (!address) return null;
  if (!profileUserId) throw new Error("Cannot save user address without a profile user ID.");
  const { rows } = await client.query(
    "SELECT address_id,street,barangay,city FROM addresses WHERE user_id=? ORDER BY address_id DESC LIMIT 1 FOR UPDATE",
    [profileUserId],
  );
  const current = rows[0];
  const previousAddress = current
    ? { street: current.street, barangay: current.barangay, city: current.city }
    : null;
  if (Object.values(address).every((value) => !value)) {
    if (current) await client.query("DELETE FROM addresses WHERE user_id=?", [profileUserId]);
    return current ? { before: previousAddress, after: null } : null;
  }
  if (current) {
    if (current.street === address.street
      && current.barangay === address.barangay
      && current.city === address.city) return null;
    await client.query(
      "UPDATE addresses SET street=?,barangay=?,city=? WHERE address_id=?",
      [address.street, address.barangay, address.city, current.address_id],
    );
  } else {
    await client.query(
      "INSERT INTO addresses(user_id,street,barangay,city) VALUES(?,?,?,?)",
      [profileUserId, address.street, address.barangay, address.city],
    );
  }
  return { before: previousAddress, after: address };
}
async function audit(accountId, type, description, client = pool) {
  await client.query("INSERT INTO activity_logs (account_id, action_type, action_description) VALUES (?, ?, ?)", [accountId, type, description || null]);
}
const loginLimiter = rateLimit({ windowMs: 15*60*1000, limit: 10, standardHeaders: "draft-8", legacyHeaders: false });
const resetLimiter = rateLimit({ windowMs: 60*60*1000, limit: 5, standardHeaders: "draft-8", legacyHeaders: false });

app.get("/api/health", async (_req,res,next)=>{ try { await pool.query("SELECT 1"); res.json({status:"ok"}); } catch(e){next(e);} });

app.post("/api/auth/login", loginLimiter, async (req,res,next)=>{
  try {
    const email = normalizeEmail(req.body.email);
    const {rows}=await pool.query(`SELECT a.*, p.first_name,p.middle_name,p.last_name,p.email,p.phone,
      ad.street,ad.barangay,ad.city
      FROM accounts a LEFT JOIN user_profiles p ON p.account_id=a.account_id
      ${PROFILE_ADDRESS_JOIN}
      WHERE LOWER(p.email)=? LIMIT 1`,[email]);
    const row=rows[0];
    if(!row) throw httpError(401,"This email does not exist.");
    if(!row.password_hash || !(await bcrypt.compare(req.body.password || "",row.password_hash))) throw httpError(401,"Invalid email or password.");
    if(row.status!=="active") throw httpError(403,row.status==="pending"?"Your account is still pending approval.":"This account is not active.");
    if(row.role==="admin"||row.role==="super_admin") {
      await pool.query("UPDATE accounts SET last_seen=NOW() WHERE account_id=?",[row.account_id]);
    }
    await audit(row.account_id,"login","Signed in to HyQual website.");
    res.cookie(COOKIE,signSession(row.account_id,Date.now()+TTL),{...SESSION_COOKIE_OPTIONS,maxAge:TTL});
    res.json({user:makeUser(row,camelProfile(row))});
  }catch(e){next(e);}
});
app.get("/api/auth/me",requireAuth,(req,res)=>res.json({user:req.user}));
app.post("/api/auth/logout",async(req,res)=>{res.clearCookie(COOKIE,SESSION_COOKIE_OPTIONS);res.status(204).end();});
app.post("/api/auth/register",async(req,res,next)=>{
  try {
    const username=String(req.body.username||req.body.email||"").trim().toLowerCase();
    const email=normalizeEmail(req.body.email);
    const phone=normalizePhone(req.body.phone||req.body.mobile);
    if(!username) throw httpError(400,"Username is required.");
    if(typeof req.body.password!=="string"||req.body.password.length<6) throw httpError(400,"Password must be at least 6 characters long.");
    const result=await withTransaction(async c=>{
      const a=await c.query("INSERT INTO accounts (username,password_hash,role,status) VALUES (?,?, 'farm_owner','pending')",[username,await bcrypt.hash(req.body.password,10)]);
      const firstName=req.body.firstName||"Pending";
      const middleName=req.body.middleName||null;
      const lastName=req.body.lastName||"User";
      await c.query(`INSERT INTO user_profiles (account_id,first_name,middle_name,last_name,email,phone) VALUES (?,?,?,?,?,?)`,
        [a.insertId,firstName,middleName,lastName,email,phone]);
      await audit(a.insertId,"account_created",formatAuditChanges(`account #${a.insertId}`,[
        {field:"role",from:null,to:roleName("farm_owner")},
        {field:"user name",from:null,to:[firstName,middleName,lastName].filter(Boolean).join(" ")},
        {field:"username",from:null,to:username},
        {field:"email",from:null,to:email},
        {field:"phone",from:null,to:phone},
      ]),c);
      return a.insertId;
    });
    res.status(201).json({id:String(result),status:"Pending"});
  }catch(e){next(e);}
});
app.post("/api/auth/password",requireAuth,async(req,res,next)=>{
  try {
    const {rows}=await pool.query("SELECT password_hash FROM accounts WHERE account_id=?",[req.account.account_id]);
    if(!(await bcrypt.compare(req.body.currentPassword||"",rows[0].password_hash))) throw httpError(400,"Current password is incorrect.");
    if(typeof req.body.newPassword!=="string"||req.body.newPassword.length<6) throw httpError(400,"New password must be at least 6 characters.");
    await withTransaction(async c=>{
      await c.query("UPDATE accounts SET password_hash=? WHERE account_id=?",[await bcrypt.hash(req.body.newPassword,10),req.account.account_id]);
      await audit(req.account.account_id,"password_changed","Changed password (value not recorded).",c);
    });
    res.status(204).end();
  }catch(e){next(e);}
});
app.post("/api/auth/forgot-password",resetLimiter,async(req,res,next)=>{
  try{
    const email=normalizeEmail(req.body.email);
    const exposeResetToken=process.env.NODE_ENV!=="production"&&process.env.EXPOSE_RESET_TOKEN==="true";
    const {rows}=await pool.query("SELECT a.account_id,p.email,CONCAT_WS(' ',NULLIF(p.first_name,''),NULLIF(p.middle_name,''),NULLIF(p.last_name,'')) AS full_name FROM accounts a JOIN user_profiles p ON p.account_id=a.account_id WHERE LOWER(p.email)=?",[email]);
    if(rows[0]){
      const token=crypto.randomBytes(32).toString("hex");
      await pool.query("INSERT INTO password_resets (account_id,token,expires_at,attempts) VALUES (?,?,DATE_ADD(NOW(),INTERVAL 1 HOUR),0)",[rows[0].account_id,token]);
      const resetUrl=createPasswordResetUrl({
        appUrl:process.env.APP_URL,
        origin:req.get("origin"),
        allowedOrigins,
        production:process.env.NODE_ENV==="production",
        token,
      });
      if(!exposeResetToken) {
        await sendPasswordResetEmail(rows[0].email,resetUrl,rows[0].full_name);
      }
      if(process.env.NODE_ENV!=="production") res.json({message:"If the account exists, reset instructions have been prepared.",...(exposeResetToken?{token}:{})});
      else res.json({message:"If the account exists, reset instructions have been sent."});
    }else res.json({message:"If the account exists, reset instructions have been sent."});
  }catch(e){next(e);}
});
app.post("/api/auth/reset-password",async(req,res,next)=>{
 try{
   const {token,password}=req.body;
   if(typeof password!=="string"||password.length<6) throw httpError(400,"Password must be at least 6 characters.");
   const {rows}=await pool.query("SELECT reset_id,account_id FROM password_resets WHERE token=? AND used=0 AND expires_at>NOW() ORDER BY created_at DESC LIMIT 1",[token]);
   if(!rows[0]) throw httpError(400,"This reset link is invalid or expired.");
   await withTransaction(async c=>{
    await c.query("UPDATE accounts SET password_hash=? WHERE account_id=?",[await bcrypt.hash(password,10),rows[0].account_id]);
    await c.query("UPDATE password_resets SET used=1 WHERE reset_id=?",[rows[0].reset_id]);
    await audit(rows[0].account_id,"password_changed","Changed password through password recovery (value not recorded).",c);
   });
   res.status(204).end();
 }catch(e){next(e);}
});

app.get("/api/users",requireAuth,requireSuperadmin,async(_req,res,next)=>{
 try{
  const {rows}=await pool.query(`SELECT a.*,p.first_name,p.middle_name,p.last_name,p.email,p.phone,
    ad.street,ad.barangay,ad.city
    FROM accounts a LEFT JOIN user_profiles p ON p.account_id=a.account_id
    ${PROFILE_ADDRESS_JOIN} WHERE NOT (a.role='admin' AND a.status='disabled')
    ORDER BY a.created_at DESC LIMIT 5000`);
  res.json(rows.map(r=>makeUser(r,camelProfile(r))));
 }catch(e){next(e);}
});
app.post("/api/users",requireAuth,requireSuperadmin,async(req,res,next)=>{
 try{
  const username=String(req.body.username||req.body.email||"").trim().toLowerCase(), email=normalizeEmail(req.body.email);
  const phone=normalizePhone(req.body.phone||req.body.mobile);
  const address=getAddressInput(req.body);
  if(!req.body.password||req.body.password.length<6) throw httpError(400,"Password must be at least 6 characters.");
  const role=({ "Superadmin":"super_admin","BFAR Admin":"admin","Farm Owner":"farm_owner",super_admin:"super_admin",admin:"admin",farm_owner:"farm_owner"})[req.body.role]||"farm_owner";
  const status=({Active:"active",Pending:"pending",Inactive:"disabled",Rejected:"rejected",active:"active",pending:"pending",disabled:"disabled",rejected:"rejected"})[req.body.status]||"active";
  const id=await withTransaction(async c=>{
   if(role==="super_admin"){
    await assertSuperadminCreationAllowed(c,req.account.account_id);
   }
   if(role==="admin"&&status==="active"){
    await disableActiveBfarAdmins(c,{
     actorAccountId:req.account.account_id,
     confirmed:req.body.replaceActiveAdmin===true,
     audit,
    });
   }
   const a=await c.query("INSERT INTO accounts(username,password_hash,role,status) VALUES(?,?,?,?)",[username,await bcrypt.hash(req.body.password,10),role,status]);
   const firstName=req.body.firstName||"";
   const middleName=req.body.middleName||null;
   const lastName=req.body.lastName||"";
   const profile=await c.query("INSERT INTO user_profiles(account_id,first_name,middle_name,last_name,email,phone) VALUES(?,?,?,?,?,?)",[a.insertId,firstName,middleName,lastName,email,phone]);
   const addressChange=await saveUserAddress(c,profile.insertId,address);
   const createdFields=[
    {field:"role",from:null,to:roleName(role)},
    {field:"user name",from:null,to:[firstName,middleName,lastName].filter(Boolean).join(" ")},
    {field:"username",from:null,to:username},
    {field:"email",from:null,to:email},
    {field:"phone",from:null,to:phone},
   ];
   if(addressChange?.after){
    for(const field of ["street","barangay","city"]){
     createdFields.push({field,from:null,to:addressChange.after[field]});
    }
   }
   await audit(req.account.account_id,"account_created",formatAuditChanges(`account #${a.insertId}`,createdFields),c);
   return a.insertId;
  });
  res.status(201).json({id:String(id)});
 }catch(e){next(e);}
});
app.patch("/api/users/:id",requireAuth,async(req,res,next)=>{
 try{
  const id=Number(req.params.id);
  const phone=normalizePhone(req.body.phone ?? req.body.mobile);
  const address=getAddressInput(req.body);
  if(req.body.password!==undefined&&req.account.role!=="super_admin") {
   throw httpError(403,"Only a superadmin may reset a user's password.");
  }
  if(req.body.password!==undefined&&(typeof req.body.password!=="string"||req.body.password.length<6)) {
   throw httpError(400,"Password must be at least 6 characters.");
  }
  if(address && req.account.role!=="super_admin") {
   throw httpError(403,"Only a superadmin may update a user's address.");
  }
  if(req.account.role!=="super_admin"&&id!==req.account.account_id) throw httpError(403,"You may only update your own profile.");
  if(req.body.email!==undefined && id===req.account.account_id && req.account.role!=="super_admin") {
   throw httpError(403,"You cannot change your own email address.");
  }
  const updated=await withTransaction(async c=>{
   if(req.account.role==="super_admin"&&["Active","active"].includes(req.body.status)){
    await assertBfarAdminActivationAvailable(c,{
     actorAccountId:req.account.account_id,
     targetAccountId:id,
    });
   }
   const {rows}=await c.query(`SELECT a.*,p.user_id,p.first_name,p.middle_name,p.last_name,p.email,p.phone
    FROM accounts a LEFT JOIN user_profiles p ON p.account_id=a.account_id
    WHERE a.account_id=? FOR UPDATE`,[id]);
   if(!rows[0]) throw httpError(404,"User not found.");
   if(req.body.farmName!==undefined){
    if(req.account.role!=="super_admin") throw httpError(403,"Only a superadmin may update an aquafarm name.");
    if(typeof req.body.farmName!=="string") throw httpError(400,"Aquafarm name must be text.");
    const requestedFarmName=req.body.farmName.trim();
    const {rows:farmRows}=await c.query(
     "SELECT farm_id,farm_name FROM aquaculture_farms WHERE owner_id=? ORDER BY farm_id FOR UPDATE",
     [id],
    );
    const currentFarmName=farmRows.map(farm=>farm.farm_name).join(", ");
    if(requestedFarmName!==currentFarmName){
     if(farmRows.length===0) throw httpError(400,"This account does not have an aquafarm to rename.");
     if(farmRows.length>1) throw httpError(400,"This account has multiple aquafarms; edit a specific aquafarm name.");
     if(!requestedFarmName) throw httpError(400,"Aquafarm name cannot be empty.");
     const farm=farmRows[0];
     if(!auditValuesEqual(farm.farm_name,requestedFarmName)){
      await c.query("UPDATE aquaculture_farms SET farm_name=? WHERE farm_id=?",[requestedFarmName,farm.farm_id]);
      await audit(req.account.account_id,"farm_updated",formatAuditChanges(`farm #${farm.farm_id}`,[
       {field:"farm name",from:farm.farm_name,to:requestedFarmName},
      ]),c);
     }
    }
   }
   const accountChanges=[];
   if(req.body.password!==undefined) {
    await c.query("UPDATE accounts SET password_hash=? WHERE account_id=?",[await bcrypt.hash(req.body.password,10),id]);
    await audit(req.account.account_id,"password_reset",`Reset password for account #${id} (value not recorded).`,c);
   }
   if(req.account.role==="super_admin"){
    const map={Active:"active",Pending:"pending",Inactive:"inactive",Suspended:"suspended",Rejected:"rejected",active:"active",inactive:"inactive",disabled:"disabled",suspended:"suspended",rejected:"rejected"};
    if(req.body.status==="archived"||req.body.archived===true){
     await c.query("UPDATE accounts SET status_before_archive=IF(status='archived',status_before_archive,status),status='archived' WHERE account_id=?",[id]);
     if(rows[0].status!=="archived"){
      accountChanges.push({field:"status",from:statusName(rows[0].status),to:statusName("archived")});
     }
    }else if(req.body.archived===false){
     await c.query("UPDATE accounts SET status=COALESCE(status_before_archive,'active'),status_before_archive=NULL WHERE account_id=? AND status='archived'",[id]);
     const restoredStatus=rows[0].status==="archived"?(rows[0].status_before_archive||"active"):rows[0].status;
     if(rows[0].status!==restoredStatus){
      accountChanges.push({field:"status",from:statusName(rows[0].status),to:statusName(restoredStatus)});
     }
    }else if(req.body.status){
     const nextStatus=map[req.body.status]||req.body.status;
     await c.query("UPDATE accounts SET status=? WHERE account_id=?",[nextStatus,id]);
     if(!auditValuesEqual(rows[0].status,nextStatus)){
      accountChanges.push({field:"status",from:statusName(rows[0].status),to:statusName(nextStatus)});
     }
    }
    if(req.body.role!==undefined){
     const roles={"Farm Owner":"farm_owner","BFAR Admin":"admin","Superadmin":"super_admin"};
     const requestedRole=roles[req.body.role]||req.body.role;
     if(requestedRole!==rows[0].role) throw httpError(403,"A user's role cannot be changed.");
    }
   }
   const updates=new Map();
   const fields={firstName:"first_name",middleName:"middle_name",lastName:"last_name",phone:"phone",mobile:"phone"};
   for(const [key,column] of Object.entries(fields)){
    if(req.body[key]!==undefined) updates.set(column,key==="phone"||key==="mobile"?phone:req.body[key]||null);
   }
   if(req.body.email!==undefined) updates.set("email",normalizeEmail(req.body.email));
   const profileChanges=[];
   let nameChanged=false;
   const previousName=[rows[0].first_name,rows[0].middle_name,rows[0].last_name].filter(Boolean).join(" ");
   for(const [column,value] of updates){
    if(auditValuesEqual(rows[0][column],value)) continue;
    await c.query(`UPDATE user_profiles SET ${column}=? WHERE account_id=?`,[value,id]);
    if(["first_name","middle_name","last_name"].includes(column)){
     nameChanged=true;
    }else{
     const label=column==="email"?"email / login name":column==="phone"?"mobile number":column;
     profileChanges.push({field:label,from:rows[0][column],to:value});
    }
   }
   let targetName=previousName;
   if(nameChanged){
    const nextName=["first_name","middle_name","last_name"]
     .map(column=>updates.has(column)?updates.get(column):rows[0][column])
     .filter(Boolean)
     .join(" ");
    targetName=nextName||previousName;
    profileChanges.unshift({field:"full name",from:previousName,to:nextName});
   }
   const addressChange=await saveUserAddress(c,rows[0].user_id,address);
   if(addressChange){
    for(const field of ["street","barangay","city"]){
     profileChanges.push({
      field,
      from:addressChange.before?.[field]??null,
      to:addressChange.after?.[field]??null,
     });
    }
   }
   if(profileChanges.length){
    const target=id===req.account.account_id
     ?"own profile"
     :targetName?`profile for ${targetName} (account #${id})`:`profile for account #${id}`;
    await audit(req.account.account_id,"profile_updated",formatAuditChanges(target,profileChanges),c);
   }
   if(accountChanges.length){
    await audit(req.account.account_id,"account_updated",formatAuditChanges(`account #${id}`,accountChanges),c);
   }
   const {rows:updatedRows}=await c.query(`SELECT a.*,p.first_name,p.middle_name,p.last_name,p.email,p.phone,
    ad.street,ad.barangay,ad.city
    FROM accounts a LEFT JOIN user_profiles p ON p.account_id=a.account_id
    ${PROFILE_ADDRESS_JOIN} WHERE a.account_id=?`,[id]);
   return updatedRows[0];
  });
  res.json(makeUser(updated,camelProfile(updated)));
 }catch(e){next(e);}
});
app.delete("/api/users/:id",requireAuth,requireSuperadmin,async(req,res,next)=>{
 try{if(Number(req.params.id)===req.account.account_id) throw httpError(400,"You cannot delete your own account.");await pool.query("DELETE FROM accounts WHERE account_id=?",[Number(req.params.id)]);res.status(204).end();}catch(e){next(e);}
});
app.post("/api/approvals/:id/approve",requireAuth,requireSuperadmin,async(req,res,next)=>{
 try{
  await withTransaction(async c=>{
   await assertBfarAdminActivationAvailable(c,{
    actorAccountId:req.account.account_id,
    targetAccountId:Number(req.params.id),
   });
   await c.query("UPDATE accounts SET status='active' WHERE account_id=? AND status='pending'",[Number(req.params.id)]);
   await audit(req.account.account_id,"account_approved",`Approved account ${req.params.id}`,c);
  });
  res.status(204).end();
 }catch(e){next(e);}
});
app.post("/api/approvals/:id/reject",requireAuth,requireSuperadmin,async(req,res,next)=>{try{await pool.query("UPDATE accounts SET status='rejected' WHERE account_id=? AND status='pending'",[Number(req.params.id)]);await audit(req.account.account_id,"account_rejected",`Rejected account ${req.params.id}`);res.status(204).end();}catch(e){next(e);}});

async function collectionData(name, includeDeviceKeys = false){
 if(name==="directory"||name==="approvals"){
  const where=name==="approvals"?"WHERE a.status IN ('pending','rejected')":"";
  const {rows}=await pool.query(`SELECT a.*,p.first_name,p.middle_name,p.last_name,p.email,p.phone,
   ad.street,ad.barangay,ad.city
   FROM accounts a LEFT JOIN user_profiles p ON p.account_id=a.account_id
   ${PROFILE_ADDRESS_JOIN} ${where} ORDER BY a.created_at DESC LIMIT 5000`);
  return rows.map(r=>makeUser(r,camelProfile(r)));
 }
 if(name==="farms"){
  const {rows}=await pool.query(`SELECT f.*,a.account_id,a.username,p.first_name,p.last_name FROM aquaculture_farms f JOIN accounts a ON a.account_id=f.owner_id LEFT JOIN user_profiles p ON p.account_id=a.account_id ORDER BY f.farm_id`);
  return rows.map(r=>({id:String(r.farm_id),farmId:r.farm_id,farmName:r.farm_name,name:r.farm_name,ownerId:String(r.owner_id),owner:[r.first_name,r.last_name].filter(Boolean).join(" "),location:r.location||[r.street,r.barangay,r.municipality,r.province].filter(Boolean).join(", "),street:r.street,barangay:r.barangay,city:r.municipality,province:r.province,zip:r.zip_code,latitude:r.latitude==null?null:Number(r.latitude),longitude:r.longitude==null?null:Number(r.longitude),createdAt:r.created_at,updatedAt:r.updated_at}));
 }
 if(name==="ponds"){
  const {rows}=await pool.query(`SELECT p.*,
    (SELECT JSON_OBJECT('temperature',w.temperature,'phLevel',w.ph_level,'dissolvedOxygen',w.dissolved_oxygen,'salinity',w.salinity,'recordedAt',w.recorded_at)
     FROM water_quality_readings w WHERE w.pond_id=p.pond_id ORDER BY w.recorded_at DESC LIMIT 1) latest,
    (SELECT COUNT(*) FROM monitoring_devices d WHERE d.pond_id=p.pond_id AND d.status='active') active_device_count,
    (SELECT COUNT(*) FROM monitoring_devices d
     LEFT JOIN device_status s ON s.device_id=d.device_id
     WHERE d.pond_id=p.pond_id AND d.status='active'
       AND (
         (s.connectivity_status IN ('online','weak')
           AND s.last_seen_at >= CURRENT_TIMESTAMP - INTERVAL 5 MINUTE)
         OR (
           COALESCE(s.connectivity_status,'')<>'offline'
           AND EXISTS (
           SELECT 1 FROM water_quality_readings w
           WHERE w.pond_id=p.pond_id AND w.device_id=d.device_id
             AND w.recorded_at >= CURRENT_TIMESTAMP - INTERVAL 5 MINUTE
           )
         )
       )) online_device_count
    FROM ponds p ORDER BY p.pond_id`);
  return rows.map(r=>({
   id:String(r.pond_id),pondId:r.pond_id,farmId:String(r.farm_id),pondName:r.pond_name,name:r.pond_name,volume:r.volume,
   latestReading:typeof r.latest==="string"?JSON.parse(r.latest):r.latest,
   registeredDevice:Number(r.active_device_count)>0,
   deviceOnline:Number(r.online_device_count)>0,
  }));
 }
 if(name==="devices"){
  const {rows}=await pool.query(`SELECT d.*,s.battery_percentage,s.is_charging,s.connectivity_status,s.signal_strength,s.active_sensors_count,s.recorded_at,s.last_seen_at FROM monitoring_devices d LEFT JOIN device_status s ON s.device_id=d.device_id ORDER BY d.device_id`);
  return rows.map(r=>({id:String(r.device_id),deviceId:r.device_id,farmId:String(r.farm_id),pondId:r.pond_id==null?null:String(r.pond_id),deviceName:r.device_name,name:r.device_name,status:r.status,installedAt:r.installed_at,deviceKey:includeDeviceKeys?r.device_key:null,batteryPercentage:r.battery_percentage,isCharging:!!r.is_charging,connectivityStatus:r.connectivity_status,signalStrength:r.signal_strength,activeSensorsCount:r.active_sensors_count,lastSeenAt:r.last_seen_at}));
 }
 if(name==="alerts"){
  const {rows}=await pool.query("SELECT * FROM early_warning_notifications ORDER BY created_at DESC LIMIT 5000");
  return rows.map(r=>({id:String(r.notification_id),notificationId:r.notification_id,farmId:String(r.farm_id),pondId:r.pond_id==null?null:String(r.pond_id),deviceId:r.device_id==null?null:String(r.device_id),parameter:r.parameter,title:r.title,source:r.source,alertLevel:r.alert_level,status:r.alert_level,alertMessage:r.alert_message,message:r.alert_message,recommendedAction:r.recommended_action,estimatedArrivalTime:r.estimated_arrival_time,isResolved:!!r.is_resolved,isRead:!!r.is_read,createdAt:r.created_at}));
 }
 if(name==="auditLogs"){
  const {rows}=await pool.query("SELECT l.*,a.username,a.role,p.first_name,p.last_name FROM activity_logs l JOIN accounts a ON a.account_id=l.account_id LEFT JOIN user_profiles p ON p.account_id=a.account_id ORDER BY l.logged_at DESC LIMIT 5000");
  const targetIds=[...new Set(rows.flatMap(r=>{
   const match=String(r.action_description||"").match(/profile for account #(\d+)/i);
   return match?[Number(match[1])]:[];
  }))];
  const targetNames=new Map();
  if(targetIds.length){
   const placeholders=targetIds.map(()=>"?").join(",");
   const {rows:targets}=await pool.query(`SELECT a.account_id,a.username,p.first_name,p.middle_name,p.last_name
    FROM accounts a LEFT JOIN user_profiles p ON p.account_id=a.account_id
    WHERE a.account_id IN (${placeholders})`,targetIds);
   for(const target of targets){
    const fullName=[target.first_name,target.middle_name,target.last_name].filter(Boolean).join(" ");
    targetNames.set(Number(target.account_id),fullName||target.username);
   }
  }
  return rows.map(r=>{
   let detail=r.action_description;
   const match=String(detail||"").match(/profile for account #(\d+)/i);
   const targetName=match&&targetNames.get(Number(match[1]));
   if(targetName) detail=detail.replace(match[0],`profile for ${targetName} (account #${match[1]})`);
   return {id:String(r.log_id),actorId:String(r.account_id),actor:[r.first_name,r.last_name].filter(Boolean).join(" ")||r.username,actorRole:roleName(r.role),type:r.action_type,action:r.action_type,detail,createdAt:r.logged_at};
  });
 }
 throw httpError(404,"Collection not found.");
}
app.get("/api/collections/:collection",requireAuth,async(req,res,next)=>{
 try{
  const name=req.params.collection;
  if(!["farms","ponds","devices","alerts","approvals","auditLogs","directory"].includes(name)) throw httpError(404,"Collection not found.");
  if(["approvals","auditLogs"].includes(name)&&req.account.role!=="super_admin") throw httpError(403,"Superadmin access is required.");
  res.json(await collectionData(name, req.account.role==="super_admin"));
 }catch(e){next(e);}
});
app.post("/api/collections/:collection",requireAuth,requireSuperadmin,async(req,res,next)=>{
 try{
  const n=req.params.collection,b=req.body;
  if(n==="farms"){
   const farm={
    ownerId:Number(b.ownerId),
    farmName:b.farmName||b.name||"New farm",
    street:b.street||null,
    barangay:b.barangay||null,
    city:b.city||b.municipality||null,
    province:b.province||null,
    zip:b.zip||b.zipCode||null,
    location:b.location||null,
   };
   const id=await withTransaction(async c=>{
    const r=await c.query("INSERT INTO aquaculture_farms(owner_id,farm_name,street,barangay,municipality,province,zip_code,location) VALUES(?,?,?,?,?,?,?,?)",[farm.ownerId,farm.farmName,farm.street,farm.barangay,farm.city,farm.province,farm.zip,farm.location]);
    await audit(req.account.account_id,"farm_created",formatAuditChanges(`farm #${r.insertId}`,[
     {field:"owner account",from:null,to:farm.ownerId},
     {field:"farm name",from:null,to:farm.farmName},
     {field:"street",from:null,to:farm.street},
     {field:"barangay",from:null,to:farm.barangay},
     {field:"city",from:null,to:farm.city},
     {field:"province",from:null,to:farm.province},
     {field:"ZIP code",from:null,to:farm.zip},
     {field:"location",from:null,to:farm.location},
    ]),c);
    return r.insertId;
   });
   return res.status(201).json({id:String(id)});
  }
  if(n==="ponds"){
   const pond={farmId:Number(b.farmId),pondName:b.pondName||b.name||"New pond",volume:b.volume??null};
   const id=await withTransaction(async c=>{
    const r=await c.query("INSERT INTO ponds(farm_id,pond_name,volume) VALUES(?,?,?)",[pond.farmId,pond.pondName,pond.volume]);
    await audit(req.account.account_id,"pond_created",formatAuditChanges(`pond #${r.insertId}`,[
     {field:"farm ID",from:null,to:pond.farmId},
     {field:"pond name",from:null,to:pond.pondName},
     {field:"volume",from:null,to:pond.volume},
    ]),c);
    return r.insertId;
   });
   return res.status(201).json({id:String(id)});
  }
  if(n==="devices"){
   const farmId=Number(b.farmId);
   const pondId=b.pondId?Number(b.pondId):null;
   const deviceName=String(b.deviceName||b.name||"").trim();
   if(!Number.isInteger(farmId)||farmId<1)throw httpError(400,"A valid farmId is required.");
   if(!deviceName||deviceName.length>100)throw httpError(400,"Device name is required and must be 100 characters or fewer.");
   const {rows:farmRows}=await pool.query("SELECT farm_id FROM aquaculture_farms WHERE farm_id=?",[farmId]);
   if(!farmRows[0])throw httpError(400,"The selected farm does not exist.");
   if(pondId!==null){
    if(!Number.isInteger(pondId)||pondId<1)throw httpError(400,"A valid pondId is required.");
    const {rows:pondRows}=await pool.query("SELECT pond_id FROM ponds WHERE pond_id=? AND farm_id=?",[pondId,farmId]);
    if(!pondRows[0])throw httpError(400,"The selected pond does not belong to this farm.");
   }
   const key=generateDeviceKey();
   const device={farmId,pondId,deviceName,status:"active"};
   const id=await withTransaction(async c=>{
    const r=await c.query("INSERT INTO monitoring_devices(farm_id,pond_id,device_name,status,device_key) VALUES(?,?,?,?,?)",[device.farmId,device.pondId,device.deviceName,device.status,key]);
    await audit(req.account.account_id,"device_created",formatAuditChanges(`device #${r.insertId}`,[
     {field:"farm ID",from:null,to:device.farmId},
     {field:"pond ID",from:null,to:device.pondId},
     {field:"device name",from:null,to:device.deviceName},
     {field:"status",from:null,to:device.status},
    ]),c);
    return r.insertId;
   });
   return res.status(201).json({id:String(id),deviceKey:key});
  }
  if(n==="alerts"){
   const alert={farmId:Number(b.farmId),pondId:b.pondId?Number(b.pondId):null,deviceId:b.deviceId?Number(b.deviceId):null,parameter:b.parameter||null,title:b.title||"Notification",alertLevel:b.alertLevel||b.status||"low",alertMessage:b.alertMessage||b.message||"",recommendedAction:b.recommendedAction||null};
   const id=await withTransaction(async c=>{
    const r=await c.query("INSERT INTO early_warning_notifications(farm_id,pond_id,device_id,parameter,title,alert_level,alert_message,recommended_action) VALUES(?,?,?,?,?,?,?,?)",[alert.farmId,alert.pondId,alert.deviceId,alert.parameter,alert.title,alert.alertLevel,alert.alertMessage,alert.recommendedAction]);
    await audit(req.account.account_id,"alert_created",formatAuditChanges(`alert #${r.insertId}`,[
     {field:"farm ID",from:null,to:alert.farmId},
     {field:"pond ID",from:null,to:alert.pondId},
     {field:"device ID",from:null,to:alert.deviceId},
     {field:"parameter",from:null,to:alert.parameter},
     {field:"title",from:null,to:alert.title},
     {field:"alert level",from:null,to:alert.alertLevel},
     {field:"message",from:null,to:alert.alertMessage},
     {field:"recommended action",from:null,to:alert.recommendedAction},
    ]),c);
    return r.insertId;
   });
   return res.status(201).json({id:String(id)});
  }
  throw httpError(403,"This collection cannot be created through this API.");
 }catch(e){next(e);}
});
app.patch("/api/collections/:collection/:id",requireAuth,async(req,res,next)=>{
 try{
  const n=req.params.collection,id=Number(req.params.id),b=req.body;
  if(n==="farms"||n==="ponds"){
   await withTransaction(async c=>{
    const isFarm=n==="farms";
    const table=isFarm?"aquaculture_farms":"ponds";
    const idColumn=isFarm?"farm_id":"pond_id";
    const {rows}=await c.query(
     isFarm
      ?"SELECT farm_id,owner_id,farm_name,street,barangay,municipality,province,zip_code,location,latitude,longitude FROM aquaculture_farms WHERE farm_id=? FOR UPDATE"
      :"SELECT p.pond_id,p.farm_id,p.pond_name,p.volume,f.owner_id FROM ponds p JOIN aquaculture_farms f ON f.farm_id=p.farm_id WHERE p.pond_id=? FOR UPDATE",
     [id],
    );
    const current=rows[0];
    if(!current) throw httpError(404,isFarm?"Farm not found.":"Pond not found.");
    const isOwner=req.account.role==="farm_owner"&&Number(current.owner_id)===req.account.account_id;
    const isAdmin=req.account.role==="admin";
    if(req.account.role!=="super_admin"&&!isOwner&&!isAdmin) throw httpError(403,"You may only edit a farm or pond that you own.");
    const fields=isFarm
     ?{farmName:"farm_name",name:"farm_name",ownerId:"owner_id",street:"street",barangay:"barangay",city:"municipality",municipality:"municipality",province:"province",zip:"zip_code",location:"location",latitude:"latitude",longitude:"longitude"}
     :{pondName:"pond_name",name:"pond_name",farmId:"farm_id",volume:"volume"};
    const updates=new Map();
    for(const [key,column] of Object.entries(fields)){
     if(b[key]!==undefined) updates.set(column,b[key]);
    }
    if(isFarm&&(b.latitude!==undefined||b.longitude!==undefined)){
     if(b.latitude===undefined||b.longitude===undefined) throw httpError(400,"Latitude and longitude must both be provided.");
     try{
      const coordinates=normalizeFarmCoordinates(b.latitude,b.longitude);
      updates.set("latitude",coordinates.latitude);
      updates.set("longitude",coordinates.longitude);
     }catch(error){
      if(error instanceof RangeError) throw httpError(400,error.message);
      throw error;
     }
    }
    if(isAdmin&&(!isFarm||[...updates.keys()].some(column=>!["latitude","longitude"].includes(column)))){
     throw httpError(403,"BFAR Admins may only update farm map coordinates.");
    }
    const ownerEditableColumns=isFarm?["farm_name","latitude","longitude"]:["pond_name"];
    if(isOwner&&[...updates.keys()].some(column=>!ownerEditableColumns.includes(column))){
     throw httpError(403,isFarm?"Farm owners may only edit farm names and coordinates.":"Farm owners may only edit pond names.");
    }
    const labels=isFarm
     ?{farm_name:"farm name",owner_id:"owner",street:"street",barangay:"barangay",municipality:"municipality",province:"province",zip_code:"ZIP code",location:"location",latitude:"latitude",longitude:"longitude"}
     :{pond_name:"pond name",farm_id:"farm",volume:"volume"};
    const changes=[];
    for(const [column,value] of updates){
     const normalizedValue=column==="owner_id"||column==="farm_id" ? Number(value) : value;
     if(auditValuesEqual(current[column],normalizedValue)) continue;
     await c.query(`UPDATE ${table} SET ${column}=? WHERE ${idColumn}=?`,[normalizedValue,id]);
     changes.push({field:labels[column],from:current[column],to:normalizedValue});
    }
    if(changes.length){
     const entity=isFarm?`farm #${id}`:`pond #${id}`;
     await audit(req.account.account_id,isFarm?"farm_updated":"pond_updated",formatAuditChanges(entity,changes),c);
    }
   });
  }
  else if(n==="devices"){
   if(req.account.role!=="super_admin")throw httpError(403,"Superadmin access is required.");
   await withTransaction(async c=>{
    const {rows}=await c.query("SELECT device_id,farm_id,pond_id,device_name,status FROM monitoring_devices WHERE device_id=? FOR UPDATE",[id]);
    if(!rows[0])throw httpError(404,"Device not found.");
    const current=rows[0];
    const fields={deviceName:["device_name","device name"],status:["status","status"],farmId:["farm_id","farm ID"],pondId:["pond_id","pond ID"]};
    const changes=[];
    for(const[key,[column,label]]of Object.entries(fields)){
     if(b[key]===undefined)continue;
     const value=b[key]===""?null:(column==="farm_id"||column==="pond_id"?Number(b[key]):b[key]);
     if(auditValuesEqual(current[column],value))continue;
     await c.query(`UPDATE monitoring_devices SET ${column}=? WHERE device_id=?`,[value,id]);
     changes.push({field:label,from:current[column],to:value});
    }
    if(changes.length)await audit(req.account.account_id,"device_updated",formatAuditChanges(`device #${id}`,changes),c);
   });
  }
  else if(n==="alerts"){
   if(req.account.role!=="super_admin")throw httpError(403,"Superadmin access is required.");
   await withTransaction(async c=>{
    const {rows}=await c.query("SELECT notification_id,farm_id,pond_id,device_id,parameter,title,alert_level,alert_message,recommended_action,is_resolved,is_read FROM early_warning_notifications WHERE notification_id=? FOR UPDATE",[id]);
    if(!rows[0])throw httpError(404,"Alert not found.");
    const current=rows[0];
    const fields={
     title:["title","title"],
     alertLevel:["alert_level","alert level"],
     alertMessage:["alert_message","message"],
     recommendedAction:["recommended_action","recommended action"],
     isResolved:["is_resolved","resolved"],
     isRead:["is_read","read"],
    };
    const changes=[];
    for(const[key,[column,label]]of Object.entries(fields)){
     if(b[key]===undefined)continue;
     if(auditValuesEqual(current[column],b[key]))continue;
     await c.query(`UPDATE early_warning_notifications SET ${column}=? WHERE notification_id=?`,[b[key],id]);
     changes.push({field:label,from:current[column],to:b[key]});
    }
    if(changes.length)await audit(req.account.account_id,"alert_updated",formatAuditChanges(`alert #${id}`,changes),c);
   });
  }
  else throw httpError(403,"This collection cannot be changed through this API.");
  res.json({id:String(id),...b});
 }catch(e){next(e);}
});
app.delete("/api/collections/:collection/:id",requireAuth,requireSuperadmin,async(req,res,next)=>{
 try{
  const id=Number(req.params.id);
  if(req.params.collection==="devices"){
   await withTransaction(async c=>{
    const {rows}=await c.query("SELECT device_id,status FROM monitoring_devices WHERE device_id=? FOR UPDATE",[id]);
    if(!rows[0])throw httpError(404,"Device not found.");
    if(rows[0].status!=="inactive"){
     await c.query("UPDATE monitoring_devices SET status='inactive',device_key=NULL WHERE device_id=?",[id]);
     await audit(req.account.account_id,"device_deactivated",`Deactivated device #${id} and revoked its credentials.`,c);
    }
   });
   return res.status(204).end();
  }
  const table={farms:["aquaculture_farms","farm_id"],ponds:["ponds","pond_id"],alerts:["early_warning_notifications","notification_id"]}[req.params.collection];
  if(!table)throw httpError(403,"This collection cannot be deleted through this API.");
  await pool.query(`DELETE FROM ${table[0]} WHERE ${table[1]}=?`,[id]);
  res.status(204).end();
 }catch(e){next(e);}
});
app.post("/api/audit-logs",requireAuth,async(req,res,next)=>{try{await audit(req.account.account_id,req.body.type||req.body.action||"activity",req.body.detail||req.body.action||"");res.status(204).end();}catch(e){next(e);}});
app.post("/api/presence/heartbeat",requireAuth,async(req,res,next)=>{
 try{
  if(req.account.role==="admin"||req.account.role==="super_admin") {
   await pool.query("UPDATE accounts SET last_seen=NOW() WHERE account_id=?",[req.account.account_id]);
  }
  res.status(204).end();
 }catch(e){next(e);}
});
app.get("/api/presence",requireAuth,requireSuperadmin,async(_req,res,next)=>{
 try{
  const {rows}=await pool.query(`SELECT account_id,last_seen,
    last_seen>=CURRENT_TIMESTAMP-INTERVAL ${PRESENCE_TIMEOUT_SECONDS} SECOND AS is_online
    FROM accounts WHERE role IN ('admin','super_admin') AND status='active' AND last_seen IS NOT NULL`);
  res.json(Object.fromEntries(rows.map(row=>[String(row.account_id),{
   state:row.is_online?"online":"offline",
   lastChanged:new Date(row.last_seen).getTime(),
  }])));
 }catch(e){next(e);}
});

// Lightweight route used to verify which backend build is deployed.
app.get("/api/health", async (_req, res) => {
 try {
  await pool.query("SELECT 1 AS ok");
  res.json({ ok: true, service: "hyqual-web-backend", mlAnalyticsRoute: true });
 } catch (error) {
  console.error("API health/database check failed:", error);
  res.status(503).json({ ok: false, service: "hyqual-web-backend", database: "unavailable" });
 }
});

app.get("/api/analytics/ml",requireAuth,async(req,res,next)=>{
 try{
  const ownerFilter=req.account.role==="farm_owner"?" AND f.owner_id=?":"";
  const values=req.account.role==="farm_owner"?[req.account.account_id]:[];
  const [riskResults,forecasts,riskCount,forecastCount,forecastEvaluation,mlJobRuns]=await Promise.all([
   pool.query(`SELECT r.result_id,r.farm_id,r.pond_id,r.source_reading_id,r.reading_recorded_at,
      r.risk_class,r.prob_low,r.prob_moderate,r.prob_high,r.water_quality_condition,
      r.forecast_trend,r.hybrid_status,r.details_json,r.model_version,r.calculated_at,
      f.farm_name,p.pond_name
    FROM risk_classification_results r
    JOIN aquaculture_farms f ON f.farm_id=r.farm_id
    JOIN ponds p ON p.pond_id=r.pond_id
    WHERE 1=1${ownerFilter}
    ORDER BY r.calculated_at DESC,r.result_id DESC LIMIT 100`,values),
   pool.query(`SELECT w.forecast_id,w.farm_id,w.pond_id,w.parameter,w.forecast_value,
      w.predicted_for,w.created_at,f.farm_name,p.pond_name
    FROM water_quality_forecasts w
    JOIN aquaculture_farms f ON f.farm_id=w.farm_id
    JOIN ponds p ON p.pond_id=w.pond_id
    WHERE w.predicted_for>=CURRENT_TIMESTAMP${ownerFilter}
    ORDER BY w.predicted_for ASC,w.forecast_id ASC LIMIT 500`,values),
   pool.query(`SELECT COUNT(*) AS total
    FROM risk_classification_results r
    JOIN aquaculture_farms f ON f.farm_id=r.farm_id
    WHERE 1=1${ownerFilter}`,values),
   pool.query(`SELECT COUNT(*) AS total
    FROM water_quality_forecasts w
    JOIN aquaculture_farms f ON f.farm_id=w.farm_id
    WHERE w.predicted_for>=CURRENT_TIMESTAMP${ownerFilter}`,values),
   // Historical forecasts can be evaluated only when an actual reading for
   // the same pond/parameter exists close to the forecast target time.
   pool.query(`SELECT w.parameter,w.forecast_value,w.predicted_for,w.pond_id,
      CASE w.parameter
       WHEN 'temperature' THEN r.temperature
       WHEN 'ph' THEN r.ph_level
       WHEN 'dissolved_oxygen' THEN r.dissolved_oxygen
       WHEN 'salinity' THEN r.salinity END AS actual_value
    FROM water_quality_forecasts w
    JOIN aquaculture_farms f ON f.farm_id=w.farm_id
    JOIN water_quality_readings r ON r.pond_id=w.pond_id
      AND ABS(TIMESTAMPDIFF(SECOND,r.recorded_at,w.predicted_for))<=3600
      AND ((w.parameter='temperature' AND r.temperature IS NOT NULL)
        OR (w.parameter='ph' AND r.ph_level IS NOT NULL)
        OR (w.parameter='dissolved_oxygen' AND r.dissolved_oxygen IS NOT NULL)
        OR (w.parameter='salinity' AND r.salinity IS NOT NULL))
    WHERE w.predicted_for<CURRENT_TIMESTAMP${ownerFilter}
    ORDER BY ABS(TIMESTAMPDIFF(SECOND,r.recorded_at,w.predicted_for)) ASC
    LIMIT 2000`,values),
   pool.query(`SELECT run_id,job_name,trigger_source,started_at,finished_at,status,
      ponds_seen,ponds_processed,rows_written,message
    FROM ml_job_runs ORDER BY started_at DESC,run_id DESC LIMIT 20`),
  ]);
  res.json({
   counts:{
    riskResults:Number(riskCount.rows[0].total),
    upcomingForecasts:Number(forecastCount.rows[0].total),
   },
   riskResults:riskResults.rows.map(r=>({
    id:String(r.result_id),farmId:String(r.farm_id),pondId:String(r.pond_id),
    sourceReadingId:String(r.source_reading_id),readingRecordedAt:r.reading_recorded_at,
    riskClass:r.risk_class,probLow:r.prob_low,probModerate:r.prob_moderate,probHigh:r.prob_high,
    waterQualityCondition:r.water_quality_condition,forecastTrend:r.forecast_trend,
    hybridStatus:r.hybrid_status,details:r.details_json,modelVersion:r.model_version,
    calculatedAt:r.calculated_at,farmName:r.farm_name,pondName:r.pond_name,
   })),
   forecasts:forecasts.rows.map(r=>({
    id:String(r.forecast_id),farmId:String(r.farm_id),pondId:String(r.pond_id),
    parameter:r.parameter,value:r.forecast_value,predictedFor:r.predicted_for,
    createdAt:r.created_at,farmName:r.farm_name,pondName:r.pond_name,
   })),
   forecastEvaluationSamples:forecastEvaluation.rows.map(r=>({
    parameter:({temperature:"temp",ph:"ph",dissolved_oxygen:"do",salinity:"sal"})[r.parameter],
    forecast:Number(r.forecast_value),actual:Number(r.actual_value),predictedFor:r.predicted_for,
   })),
   mlJobRuns:mlJobRuns.rows.map(r=>({
    id:String(r.run_id),jobName:r.job_name,triggerSource:r.trigger_source,
    startedAt:r.started_at,finishedAt:r.finished_at,status:r.status,
    pondsSeen:Number(r.ponds_seen),pondsProcessed:Number(r.ponds_processed),
    rowsWritten:Number(r.rows_written),message:r.message,
   })),
  });
 }catch(e){next(e);}
});

app.post("/api/device/registrations",requireAuth,async(req,res,next)=>{
 try{
  const b=req.body;if(!b.farmId)throw httpError(400,"farmId is required.");
  const {rows}=await pool.query("SELECT farm_id FROM aquaculture_farms WHERE farm_id=?",[Number(b.farmId)]);if(!rows[0])throw httpError(400,"The selected farm does not exist.");
  const key=generateDeviceKey();
  const device={farmId:Number(b.farmId),pondId:b.pondId?Number(b.pondId):null,deviceName:b.deviceName||b.name||"Monitoring device"};
  const id=await withTransaction(async c=>{
   const r=await c.query("INSERT INTO monitoring_devices(farm_id,pond_id,device_name,status,device_key) VALUES(?,?,?,?,?)",[device.farmId,device.pondId,device.deviceName,"active",key]);
   await audit(req.account.account_id,"device_created",formatAuditChanges(`device #${r.insertId}`,[
    {field:"farm ID",from:null,to:device.farmId},
    {field:"pond ID",from:null,to:device.pondId},
    {field:"device name",from:null,to:device.deviceName},
    {field:"status",from:null,to:"active"},
   ]),c);
   return r.insertId;
  });
  res.status(201).json({id:String(id),deviceId:String(id),deviceKey:key});
 }catch(e){next(e);}
});
app.post("/api/devices/:deviceId/credentials",requireAuth,requireSuperadmin,async(req,res,next)=>{
 try{
  const id=Number(req.params.deviceId);
  const token=generateDeviceKey();
  await withTransaction(async c=>{
   const {rows}=await c.query("SELECT device_id FROM monitoring_devices WHERE device_id=? FOR UPDATE",[id]);
   if(!rows[0])throw httpError(404,"Device not found.");
   await c.query("UPDATE monitoring_devices SET device_key=? WHERE device_id=?",[token,id]);
   await audit(req.account.account_id,"device_credentials_provisioned",`Provisioned credentials for device #${id} (secret not recorded).`,c);
  });
  res.status(201).json({deviceId:String(id),token});
 }catch(e){next(e);}
});
app.delete("/api/devices/:deviceId/credentials",requireAuth,requireSuperadmin,async(req,res,next)=>{
 try{
  const id=Number(req.params.deviceId);
  await withTransaction(async c=>{
   const {rows}=await c.query("SELECT device_id,device_key FROM monitoring_devices WHERE device_id=? FOR UPDATE",[id]);
   if(!rows[0])throw httpError(404,"Device not found.");
   if(rows[0].device_key){
    await c.query("UPDATE monitoring_devices SET device_key=NULL WHERE device_id=?",[id]);
    await audit(req.account.account_id,"device_credentials_revoked",`Revoked credentials for device #${id} (secret not recorded).`,c);
   }
  });
  res.status(204).end();
 }catch(e){next(e);}
});
async function requireDevice(req,res,next){try{const id=Number(req.get("x-device-id"));const key=req.get("x-device-token")||"";const {rows}=await pool.query("SELECT device_id,device_key,pond_id FROM monitoring_devices WHERE device_id=? AND status='active'",[id]);if(!rows[0]||!rows[0].device_key||rows[0].device_key!==key)throw httpError(401,"Device credentials are invalid or revoked.");req.device=rows[0];next();}catch(e){next(e);}}
app.post("/api/device/state",requireDevice,async(req,res,next)=>{
 try{const b=req.body;const allowed=["battery","status","assignment"];if(!allowed.includes(b.stateKey)||b.value===undefined)throw httpError(400,"A supported stateKey and value are required.");
  if(b.stateKey==="assignment"){const pondId=Number(b.value?.pondId??b.value);await pool.query("UPDATE monitoring_devices SET pond_id=? WHERE device_id=?",[pondId||null,req.device.device_id]);}
  if(b.stateKey==="battery"){await pool.query(`INSERT INTO device_status(device_id,battery_percentage,last_seen_at,recorded_at) VALUES(?,?,NOW(),NOW()) ON DUPLICATE KEY UPDATE battery_percentage=VALUES(battery_percentage),last_seen_at=NOW(),recorded_at=NOW()`,[req.device.device_id,Number(b.value)]);}
  if(b.stateKey==="status"){const val=typeof b.value==="string"?b.value:b.value.status;const status=["online","offline","weak"].includes(val)?val:"online";await pool.query(`INSERT INTO device_status(device_id,connectivity_status,last_seen_at,recorded_at) VALUES(?,?,NOW(),NOW()) ON DUPLICATE KEY UPDATE connectivity_status=VALUES(connectivity_status),last_seen_at=NOW(),recorded_at=NOW()`,[req.device.device_id,status]);await syncDeviceOfflineAlerts();}
  res.status(204).end();
 }catch(e){next(e);}
});
app.get("/api/device/state/:stateKey",requireAuth,async(req,res,next)=>{
 try{const {rows}=await pool.query("SELECT d.device_id,d.pond_id,s.battery_percentage,s.connectivity_status,s.signal_strength,s.active_sensors_count,s.last_seen_at FROM monitoring_devices d LEFT JOIN device_status s ON s.device_id=d.device_id WHERE d.device_id=?",[Number(req.query.deviceId||1)]);if(!rows[0])return res.json(null);const r=rows[0];const key=req.params.stateKey;res.json(key==="assignment"?{pondId:r.pond_id}:key==="battery"?r.battery_percentage:key==="status"?{status:r.connectivity_status,signalStrength:r.signal_strength,activeSensorsCount:r.active_sensors_count,lastSeenAt:r.last_seen_at}:null);}catch(e){next(e);}
});
app.post("/api/device/readings",requireDevice,async(req,res,next)=>{
 try{
  const b=req.body, list=Array.isArray(b.readings)?b.readings:[b];if(!list.length||list.length>500)throw httpError(400,"Submit between 1 and 500 readings per request.");
  const {rows:dev}=await pool.query("SELECT pond_id,farm_id FROM monitoring_devices WHERE device_id=?",[req.device.device_id]);if(!dev[0]||!dev[0].pond_id)throw httpError(400,"Assign this device to a pond before uploading readings.");
  const convert={temperature:"temperature",ph:"ph_level",do:"dissolved_oxygen",dissolved_oxygen:"dissolved_oxygen",salinity:"salinity",ec:"salinity"};
  await withTransaction(async c=>{for(const r of list){
   const p=convert[r.parameter];const val=Number(r.value);if(!p||!Number.isFinite(val))throw httpError(400,"Each reading requires a supported parameter and numeric value.");
   const columns={temperature:"temperature",ph_level:"ph_level",dissolved_oxygen:"dissolved_oxygen",salinity:"salinity"};
   const data={temperature:null,ph_level:null,dissolved_oxygen:null,salinity:null};data[p]=val;
   const date=r.createdAt?new Date(r.createdAt):new Date();if(Number.isNaN(date.getTime()))throw httpError(400,"Invalid reading timestamp.");
   await c.query("INSERT INTO water_quality_readings(device_id,pond_id,temperature,ph_level,dissolved_oxygen,salinity,recorded_at) VALUES(?,?,?,?,?,?,?)",[req.device.device_id,dev[0].pond_id,data.temperature,data.ph_level,data.dissolved_oxygen,data.salinity,date]);
   await c.query(`INSERT INTO device_status(device_id,connectivity_status,active_sensors_count,last_seen_at,recorded_at) VALUES(?,'online',4,NOW(),NOW()) ON DUPLICATE KEY UPDATE connectivity_status='online',last_seen_at=NOW(),recorded_at=NOW()`,[req.device.device_id]);
  }});
  res.status(201).json({inserted:list.length});
 }catch(e){next(e);}
});
app.get("/api/device/readings/:parameter",requireAuth,async(req,res,next)=>{
 try{
  const col=({temperature:"temperature",ph:"ph_level",do:"dissolved_oxygen",dissolved_oxygen:"dissolved_oxygen",salinity:"salinity",ec:"salinity"})[req.params.parameter];
  if(!col)throw httpError(400,"Unsupported reading parameter.");
  const limit=Math.max(1,Math.min(5000,Number(req.query.limit)||2000));
  const pondId=req.query.pondId==null?null:Number(req.query.pondId);
  if(pondId!==null&&(!Number.isInteger(pondId)||pondId<1))throw httpError(400,"Invalid pond ID.");
  const farmId=req.query.farmId==null?null:Number(req.query.farmId);
  if(farmId!==null&&(!Number.isInteger(farmId)||farmId<1))throw httpError(400,"Invalid farm ID.");
  const conditions=[`w.${col} IS NOT NULL`];
  const values=[];
  if(pondId!==null){conditions.push("w.pond_id=?");values.push(pondId);}
  if(farmId!==null){conditions.push("p.farm_id=?");values.push(farmId);}
  const farmJoin=farmId===null?"":"JOIN ponds p ON p.pond_id=w.pond_id";
  const {rows}=await pool.query(
   `SELECT w.reading_id,w.device_id,w.pond_id,w.${col} AS value,w.recorded_at
    FROM water_quality_readings w ${farmJoin}
    WHERE ${conditions.join(" AND ")} ORDER BY w.recorded_at DESC LIMIT ${limit}`,
   values,
  );
  res.json(rows.reverse().map(r=>({id:r.reading_id,deviceId:r.device_id,pondId:r.pond_id,parameter:req.params.parameter,value:Number(r.value),createdAt:new Date(r.recorded_at).toISOString()})));
 }catch(e){next(e);}
});
app.get("/api/reports/readings",requireAuth,async(req,res,next)=>{
 try{
  const from=typeof req.query.from==="string"?new Date(req.query.from):null;
  const to=typeof req.query.to==="string"?new Date(req.query.to):null;
  if(!from||!to||!Number.isFinite(from.getTime())||!Number.isFinite(to.getTime())||from>=to){
   throw httpError(400,"Valid from and to timestamps are required.");
  }
  if(to-from>8*24*60*60*1000)throw httpError(400,"Report period cannot exceed eight days.");
  const {rows}=await pool.query(
   `SELECT pond_id,
     AVG(temperature) AS temperature_average,MIN(temperature) AS temperature_min,MAX(temperature) AS temperature_max,COUNT(temperature) AS temperature_count,
     AVG(ph_level) AS ph_average,MIN(ph_level) AS ph_min,MAX(ph_level) AS ph_max,COUNT(ph_level) AS ph_count,
     AVG(dissolved_oxygen) AS dissolved_oxygen_average,MIN(dissolved_oxygen) AS dissolved_oxygen_min,MAX(dissolved_oxygen) AS dissolved_oxygen_max,COUNT(dissolved_oxygen) AS dissolved_oxygen_count,
     AVG(salinity) AS salinity_average,MIN(salinity) AS salinity_min,MAX(salinity) AS salinity_max,COUNT(salinity) AS salinity_count
    FROM water_quality_readings
    WHERE recorded_at>=? AND recorded_at<?
    GROUP BY pond_id`,
   [from,to],
  );
  const incidents=await pool.query(
   `SELECT pond_id,'temperature' AS parameter,temperature AS value,recorded_at FROM water_quality_readings
      WHERE recorded_at>=? AND recorded_at<? AND temperature IS NOT NULL AND (temperature<26 OR temperature>32)
    UNION ALL
    SELECT pond_id,'ph' AS parameter,ph_level AS value,recorded_at FROM water_quality_readings
      WHERE recorded_at>=? AND recorded_at<? AND ph_level IS NOT NULL AND (ph_level<7.5 OR ph_level>8.5)
    UNION ALL
    SELECT pond_id,'dissolved_oxygen' AS parameter,dissolved_oxygen AS value,recorded_at FROM water_quality_readings
      WHERE recorded_at>=? AND recorded_at<? AND dissolved_oxygen IS NOT NULL AND dissolved_oxygen<5
    UNION ALL
    SELECT pond_id,'salinity' AS parameter,salinity AS value,recorded_at FROM water_quality_readings
      WHERE recorded_at>=? AND recorded_at<? AND salinity IS NOT NULL AND (salinity<10 OR salinity>25)
    ORDER BY recorded_at`,
   [from,to,from,to,from,to,from,to],
  );
  const numeric=(value)=>value==null?null:Number(value);
  const metric=(row,key)=>({
   average:numeric(row[`${key}_average`]),
   min:numeric(row[`${key}_min`]),
   max:numeric(row[`${key}_max`]),
   count:Number(row[`${key}_count`]),
  });
  res.json({
   ponds:rows.map(row=>({
    pondId:String(row.pond_id),
    temperature:metric(row,"temperature"),
    ph:metric(row,"ph"),
    dissolvedOxygen:metric(row,"dissolved_oxygen"),
    salinity:metric(row,"salinity"),
   })),
   incidents:incidents.rows.map(row=>({
    pondId:String(row.pond_id),
    parameter:row.parameter,
    value:Number(row.value),
    recordedAt:new Date(row.recorded_at).toISOString(),
   })),
  });
 }catch(e){next(e);}
});
app.use("/api",(req,res,next)=>next(httpError(404,"API route not found.")));
app.use((err,_req,res,_next)=>{if(err.code==="ER_DUP_ENTRY")return res.status(409).json({error:"A record with that username, email, or key already exists."});console.error(err);res.status(err.status||500).json({error:err.status?err.message:"Internal server error."});});
export default app;
