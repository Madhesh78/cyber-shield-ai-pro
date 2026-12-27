const $ = (id) => document.getElementById(id);
const API_BASE = "https://cyber-shield-ai-pro.onrender.com";
let authMode = "login", chart;
function toast(message){const t=$("toast");t.textContent=message;t.classList.add("show");setTimeout(()=>t.classList.remove("show"),2600)}
async function api(path, options={}) {
  const response = await fetch(`${API_BASE}${path}`,{credentials:"include",headers:{"Content-Type":"application/json",...(options.headers||{})},...options});
  const data = await response.json().catch(()=>({}));
  if(!response.ok) throw new Error(data.error || "Request failed");
  return data;
}
function showAuth(){ $("authView").classList.remove("hidden"); $("appView").classList.add("hidden"); }
function showApp(user){ $("authView").classList.add("hidden"); $("appView").classList.remove("hidden"); $("userName").textContent=user.name; $("userEmail").textContent=user.email; $("avatar").textContent=user.name.slice(0,1).toUpperCase(); loadDashboard(); }
function setMode(mode){authMode=mode; $("loginTab").classList.toggle("active",mode==="login");$("registerTab").classList.toggle("active",mode==="register");$("nameField").classList.toggle("hidden",mode!=="register");$("authSubmit").textContent=mode==="login"?"Sign in":"Create account";$("authPassword").autocomplete=mode==="login"?"current-password":"new-password";$("authError").textContent="";}
$("loginTab").onclick=()=>setMode("login");$("registerTab").onclick=()=>setMode("register");
$("authForm").addEventListener("submit",async e=>{e.preventDefault();$("authError").textContent="";try{const payload={email:$("authEmail").value,password:$("authPassword").value};if(authMode==="register")payload.name=$("name").value;const data=await api("/api/"+(authMode==="login"?"login":"register"),{method:"POST",body:JSON.stringify(payload)});showApp(data.user)}catch(err){$("authError").textContent=err.message}});
$("logoutBtn").onclick=async()=>{try{await api("/api/logout",{method:"POST",body:"{}"});showAuth()}catch(e){toast(e.message)}};
function navigate(page){document.querySelectorAll(".page").forEach(p=>p.classList.add("hidden"));$(page).classList.remove("hidden");document.querySelectorAll(".nav").forEach(n=>n.classList.toggle("active",n.dataset.page===page));const titles={dashboard:"Security overview",url:"URL reputation screening",email:"Email content analysis",message:"Message scam screening",history:"Scan history",safety:"Online safety center",quiz:"Cyber safety quiz",reports:"Security reports"};$("pageTitle").textContent=titles[page];$("crumb").textContent=page.toUpperCase();if(page==="history")loadHistory();if(page==="quiz")renderQuiz()}
document.querySelectorAll(".nav").forEach(n=>n.onclick=()=>navigate(n.dataset.page));
document.querySelectorAll("[data-goto]").forEach(n=>n.onclick=()=>navigate(n.dataset.goto));
function verdictClass(v){return v==="HIGH RISK"?"high":v==="SUSPICIOUS"?"suspicious":"low"}
function tableRows(rows){if(!rows.length)return "<p class='tiny'>No scans yet. Run your first scan to populate this table.</p>";return `<div class="table-wrap"><table><thead><tr><th>TYPE</th><th>INPUT</th><th>RESULT</th><th>SCORE</th><th>DATE</th></tr></thead><tbody>${rows.map(r=>`<tr><td>${escapeHtml(r.scan_type.toUpperCase())}</td><td>${escapeHtml(r.input_text.slice(0,75))}</td><td><span class="tag ${verdictClass(r.verdict)}">${escapeHtml(r.verdict)}</span></td><td>${r.risk_score}/100</td><td>${new Date(r.created_at).toLocaleString()}</td></tr>`).join("")}</tbody></table></div>`}
function escapeHtml(s){return String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
async function loadDashboard(){try{const d=await api("/api/dashboard");$("totalScans").textContent=d.total;$("lowScans").textContent=d.low_risk;$("suspScans").textContent=d.suspicious;$("highScans").textContent=d.high_risk;$("recentTable").innerHTML=tableRows(d.recent);if(chart)chart.destroy();if(window.Chart){chart=new Chart($("scanChart"),{type:"doughnut",data:{labels:["Low risk","Suspicious","High risk"],datasets:[{data:[d.low_risk,d.suspicious,d.high_risk],backgroundColor:["#35c99a","#efbd55","#f36b83"],borderWidth:0}]},options:{responsive:true,plugins:{legend:{labels:{color:"#a9bfd2",font:{size:11}}}}}})}}catch(e){toast(e.message)}}
async function loadHistory(){try{const d=await api("/api/history");$("historyTable").innerHTML=tableRows(d.scans)}catch(e){toast(e.message)}}
async function runScan(type,inputId,resultId){const value=$(inputId).value.trim();if(!value){toast("Please enter content to scan.");return}const btn=type==="url"?$("urlScan"):type==="email"?$("emailScan"):$("messageScan");const old=btn.textContent;btn.disabled=true;btn.textContent="Analyzingâ€¦";try{const r=await api("/api/scan",{method:"POST",body:JSON.stringify({type,input:value})});$(resultId).innerHTML=`<div class="result-card"><div class="result-top"><div><p class="eyebrow">ANALYSIS RESULT</p><h3>${escapeHtml(r.verdict)}</h3></div><div class="score">${r.risk_score}<span class="tiny"> / 100</span></div></div><p class="tiny">Risk score Â· Higher scores indicate more risk indicators</p><ul>${r.details.map(x=>`<li>${escapeHtml(x)}</li>`).join("")}</ul>${r.safety_advice?.length?`<div class="advice"><b>Safer next steps</b><ul>${r.safety_advice.map(x=>`<li>${escapeHtml(x)}</li>`).join("")}</ul></div>`:""}<p class="disclaimer">${escapeHtml(r.disclaimer)}</p></div>`;toast("Scan saved to your history.");loadDashboard()}catch(e){toast(e.message)}finally{btn.disabled=false;btn.textContent=old}}
$("urlScan").onclick=()=>runScan("url","urlInput","urlResult");
$("emailScan").onclick=()=>runScan("email","emailInput","emailResult");
$("messageScan").onclick=()=>runScan("message","messageInput","messageResult");
(async()=>{try{const d=await api("/api/me");showApp(d.user)}catch(e){showAuth()}})();

// Short awareness quiz. No personal information is collected.
const quizItems = [
 {q:"A message says you won free game diamonds but must share your password. What should you do?",a:["Share it quickly","Do not share it; check the official game app and ask a trusted adult","Send your OTP instead"],correct:1,why:"Real support should never need your password or OTP."},
 {q:"Someone you met online asks you to keep your chat secret from your family. What is safest?",a:["Keep the secret","Send your home address","Stop, do not share details, and tell a trusted adult"],correct:2,why:"A person pressuring you to keep secrets or share private details is a warning sign."},
 {q:"An account that looks like your friend asks for urgent money. What should you do?",a:["Verify with your friend using a known phone number or another trusted channel","Send money immediately","Share the message with everyone"],correct:0,why:"Accounts can be copied or taken over. Verify requests separately."},
 {q:"A stranger threatens to post your private information. What is a good next step?",a:["Send more photos to calm them","Save evidence, block/report, and tell a trusted adult","Agree to meet them"],correct:1,why:"Do not give them more information or meet them. Get help from a trusted adult."},
 {q:"A link promises a free phone and asks for your bank details. What should you do?",a:["Enter the details","Forward it to classmates","Do not enter details; verify through the official brand website"],correct:2,why:"Unexpected prizes that request payment or sensitive information are common scam patterns."}
];
let quizIndex=0, quizScore=0, quizAnswered=false;
function renderQuiz(){
 quizAnswered=false;
 const item=quizItems[quizIndex];
 $("quizCount").textContent=`QUESTION ${quizIndex+1} OF ${quizItems.length}`;
 $("quizQuestion").textContent=item.q;
 $("quizFeedback").textContent="";
 $("quizNext").disabled=true;
 $("quizNext").textContent=quizIndex===quizItems.length-1?"See my result â†’":"Next question â†’";
 $("quizOptions").innerHTML=item.a.map((choice,i)=>`<button class="quiz-option" data-answer="${i}">${escapeHtml(choice)}</button>`).join("");
 document.querySelectorAll(".quiz-option").forEach(btn=>btn.onclick=()=>{
   if(quizAnswered)return;quizAnswered=true;
   const selected=Number(btn.dataset.answer);
   if(selected===item.correct){quizScore++;btn.classList.add("correct");$("quizFeedback").textContent="Correct! "+item.why;}
   else{btn.classList.add("wrong");document.querySelectorAll(".quiz-option")[item.correct].classList.add("correct");$("quizFeedback").textContent="Good try. "+item.why;}
   $("quizNext").disabled=false;
 });
}
$("quizNext").onclick=()=>{
 if(!quizAnswered)return;
 if(quizIndex===quizItems.length-1){
   $("quizQuestion").textContent=`You scored ${quizScore} out of ${quizItems.length}.`;
   $("quizOptions").innerHTML="<p class='muted'>Keep learning and remember: pause, verify, and ask for help.</p>";
   $("quizFeedback").textContent="You can retake the quiz any time.";
   $("quizNext").textContent="Try again";$("quizNext").disabled=false;
   $("quizNext").onclick=()=>{quizIndex=0;quizScore=0;renderQuiz()};
 }else{quizIndex++;renderQuiz()}
};

