// Keyhound Secret Scan — GitHub Action. Pure Node 20, zero dependencies.
// Reuses the same rule engine as the Keyhound VS Code extension.
"use strict";
const fs = require("fs");
const path = require("path");

// ---------------------------------------------------------------------------
// Rule engine (kept in sync with keyhound-vscode/src/rules.ts)
// ---------------------------------------------------------------------------
const WEAK_VALUES = new Set(["secret","secretkey","secret_key","changeme","change-me","changethis",
"password","passwd","pwd","123456","12345678","123456789","test","admin","default","root","example",
"your-secret","yoursecret","mysecret","supersecret","jwtsecret","jwt_secret","token","password123",
"qwerty","letmein","abc123","development","dev","todo","xxx","changeit"]);

function isWeakSecret(value, minLen){
  const v = value.trim();
  if(v.length===0) return "empty";
  const lower = v.toLowerCase();
  if(WEAK_VALUES.has(lower)) return "placeholder";
  if(/^[<{].*[>}]$/.test(v) || /your[_-]?.*here/i.test(v) || /^x{3,}$/i.test(v)) return "placeholder";
  if(v.length < minLen) return "short";
  return null;
}
const PATTERN_RULES = [
  {rule:"aws-access-key", re:"\\bAKIA[0-9A-Z]{16}\\b", sev:"error", msg:"Hardcoded AWS Access Key ID."},
  {rule:"google-api-key", re:"\\bAIza[0-9A-Za-z\\-_]{35}\\b", sev:"error", msg:"Hardcoded Google API key."},
  {rule:"github-token", re:"\\bghp_[0-9A-Za-z]{36}\\b", sev:"error", msg:"Hardcoded GitHub personal access token."},
  {rule:"github-pat", re:"\\bgithub_pat_[0-9A-Za-z_]{22,}\\b", sev:"error", msg:"Hardcoded GitHub fine-grained token."},
  {rule:"slack-token", re:"\\bxox[baprs]-[0-9A-Za-z-]{10,}\\b", sev:"error", msg:"Hardcoded Slack token."},
  {rule:"stripe-secret-key", re:"\\bsk_live_[0-9a-zA-Z]{24,}\\b", sev:"error", msg:"Hardcoded Stripe LIVE secret key."},
  {rule:"npm-token", re:"\\bnpm_[0-9A-Za-z]{36}\\b", sev:"error", msg:"Hardcoded npm access token."},
  {rule:"openai-key", re:"\\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\\b", sev:"error", msg:"Hardcoded OpenAI API key."},
  {rule:"private-key-block", re:"-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----", sev:"error", msg:"Private key committed in source."},
  {rule:"tls-verify-disabled-node", re:"NODE_TLS_REJECT_UNAUTHORIZED\\s*[=:]\\s*['\"]?0", sev:"warning", msg:"TLS certificate verification disabled."},
  {rule:"tls-verify-disabled-python", re:"verify\\s*=\\s*False", sev:"warning", msg:"TLS verification disabled (verify=False)."},
];
const SECRET_ID = "[A-Za-z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE[_-]?KEY|API[_-]?KEY|ACCESS[_-]?KEY|SESSION[_-]?SECRET|JWT[_-]?SECRET|AUTH[_-]?KEY)[A-Za-z0-9_]*";

function scanText(text, minLen){
  minLen = minLen || 16;
  const findings = [];
  for(const r of PATTERN_RULES){
    const re = new RegExp(r.re,"g"); let m;
    while((m=re.exec(text))!==null){ findings.push({index:m.index,message:r.msg,severity:r.sev,rule:r.rule}); if(m[0].length===0) re.lastIndex++; }
  }
  const assignRe = new RegExp("("+SECRET_ID+")\\s*[:=]\\s*([\"'`])([^\"'`\\n]*)\\2","gi"); let a;
  while((a=assignRe.exec(text))!==null){
    const weak = isWeakSecret(a[3], minLen);
    if(weak){ const msg = weak==="empty"?`Empty secret for "${a[1]}".`:weak==="placeholder"?`"${a[1]}" is a default/placeholder ("${a[3]}").`:`Weak secret for "${a[1]}" (${a[3].trim().length} chars).`;
      findings.push({index:a.index,message:msg,severity:"warning",rule:"weak-secret"}); }
  }
  const fbRe = new RegExp("process\\.env\\.("+SECRET_ID+")\\s*\\|\\|\\s*([\"'`])([^\"'`\\n]+)\\2","gi"); let f;
  while((f=fbRe.exec(text))!==null) findings.push({index:f.index,message:`Hardcoded fallback secret for ${f[1]}.`,severity:"warning",rule:"hardcoded-fallback"});
  const jwtRe = /jwt\.sign\s*\([^;\n]*?,\s*(["'`])([^"'`\n]+)\1/gi; let j;
  while((j=jwtRe.exec(text))!==null){ const weak=isWeakSecret(j[2],minLen);
    findings.push({index:j.index,message:weak?`jwt.sign() uses a weak hardcoded secret ("${j[2]}").`:`jwt.sign() uses a hardcoded secret literal.`,severity:"warning",rule:"jwt-hardcoded-secret"}); }
  const SEV={error:3,warning:2,info:1}, byIdx=new Map();
  for(const fn of findings){ const e=byIdx.get(fn.index); if(!e||SEV[fn.severity]>SEV[e.severity]) byIdx.set(fn.index,fn); }
  return [...byIdx.values()].sort((x,y)=>x.index-y.index);
}

// ---------------------------------------------------------------------------
// File walking + GitHub Actions integration
// ---------------------------------------------------------------------------
const SKIP_DIR = /(^|\/)(node_modules|\.git|dist|build|out|coverage|vendor|\.next|\.venv|__pycache__)(\/|$)/;
const SKIP_EXT = new Set([".png",".jpg",".jpeg",".gif",".webp",".ico",".pdf",".zip",".gz",".tgz",".lock",".map",".min.js",".woff",".woff2",".ttf",".mp4",".mp3",".exe",".bin"]);
const MAX_BYTES = 1024 * 1024; // skip files > 1MB

function walk(dir, out){
  for(const entry of fs.readdirSync(dir,{withFileTypes:true})){
    const full = path.join(dir, entry.name);
    const rel = path.relative(".", full).replace(/\\/g,"/");
    if(SKIP_DIR.test("/"+rel+"/")) continue;
    if(entry.isDirectory()) walk(full, out);
    else if(entry.isFile()){
      if(SKIP_EXT.has(path.extname(entry.name).toLowerCase())) continue;
      out.push(full);
    }
  }
  return out;
}

function lineCol(text, index){ let line=1,last=0; for(let i=0;i<index;i++){ if(text[i]==="\n"){line++;last=i+1;} } return {line, col:index-last+1}; }

function getInput(name, def){
  const env = process.env["INPUT_" + name.toUpperCase().replace(/-/g,"_")];
  return (env!==undefined && env!=="") ? env : def;
}

function main(){
  const minLen = parseInt(getInput("min-secret-length","16"),10) || 16;
  const failOn = getInput("fail-on","error");
  const files = walk(".", []);
  let errors=0, warnings=0;
  const annotate = !!process.env.GITHUB_ACTIONS;

  for(const file of files){
    let text;
    try{ const st=fs.statSync(file); if(st.size>MAX_BYTES) continue; text=fs.readFileSync(file,"utf8"); }
    catch(e){ continue; }
    if(text.indexOf("\0")!==-1) continue; // binary
    const findings = scanText(text, minLen);
    const rel = path.relative(".", file).replace(/\\/g,"/");
    for(const fnd of findings){
      const {line,col} = lineCol(text, fnd.index);
      if(fnd.severity==="error") errors++; else warnings++;
      const gh = fnd.severity==="error" ? "error" : "warning";
      const msg = `[${fnd.rule}] ${fnd.message}`;
      if(annotate){
        console.log(`::${gh} file=${rel},line=${line},col=${col}::${msg}`);
      } else {
        console.log(`${rel}:${line}:${col}  ${gh.toUpperCase()}  ${msg}`);
      }
    }
  }

  const summary = `Keyhound scanned ${files.length} files — ${errors} error(s), ${warnings} warning(s).`;
  console.log("\n" + summary);
  if(process.env.GITHUB_STEP_SUMMARY){
    try{ fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `### 🔑 Keyhound Secret Scan\n\n${summary}\n`); }catch(e){}
  }

  const shouldFail = (failOn==="error" && errors>0) || (failOn==="warning" && (errors>0||warnings>0));
  if(shouldFail){ console.error(`\nFailing build: severity threshold "${failOn}" exceeded.`); process.exit(1); }
}

try{ main(); }
catch(e){ console.error("Keyhound action crashed:", e && e.stack || e); process.exit(1); }
