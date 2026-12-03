requireAuth();
function layout(c){
    document.getElementById("app").innerHTML=`<div class="shell"><aside class="sidebar"><div class="brand"><span class="brand-mark" aria-hidden="true">◈</span> CYBERSHIELD</div><nav class="nav">
<a href="dashboard.html">Dashboard</a><a href="web-pentest.html">Phishing Link Checker</a><a href="spam-fraud.html">Spam & Fraud</a><a class="active" href="scam-alert.html">Scam Alerts</a><a href="malicious-file.html">Malicious Files</a><a href="profile.html">Profile</a><a href="settings.html">Settings</a><a href="#" id="logout">Logout</a>
</nav></aside><main class="content"><div class="topbar"><div><h1>Scam Alert Center</h1><span class="muted">Check suspicious emails for common scam and phishing indicators</span></div><span class="badge safe">● ONLINE</span></div>${c}</main></div>`;
    document.getElementById("logout").onclick=()=>{
        removeToken();
        location.href="login.html"
    }
    ;
}
layout(`
<section class="card2">
  <h3>Email Scam Checker</h3>
  <p class="muted">Paste an email you received. The checker performs a demo text-based analysis and does not send the email anywhere.</p>
  <form id="emailCheckForm">
    <label>Sender Email</label>
    <input id="sender" type="email" placeholder="sender@example.com" autocomplete="off">
    <label style="display:block;margin-top:12px">Email Subject</label>
    <input id="subject" type="text" placeholder="Your account needs verification" autocomplete="off">
    <label style="display:block;margin-top:12px">Email Message</label>
    <textarea id="emailBody" rows="9" placeholder="Paste the email message here..."></textarea>
    <div class="helper-row"><span id="emailCount" class="muted">0 characters</span><div class="actions"><button type="button" class="small-btn" id="emailSample">Load demo scam</button><button type="button" class="small-btn" id="emailClear">Clear</button></div></div><button id="emailCheckBtn" class="btn" type="submit" style="margin-top:12px">Check Email</button>
  </form>
  <div id="emailResult" style="margin-top:15px"></div>
</section>

<section class="card2" style="margin-top:15px"><div class="result-head"><h3>Recent Scam Alerts</h3><button class="small-btn" id="refreshScams">Refresh</button></div><div class="table-wrap"><table class="table"><thead><tr><th>Alert</th><th>Category</th><th>Severity</th><th>Status</th><th>Reported</th></tr></thead><tbody id="recentScams"><tr><td colspan="5" class="muted">Loading recent alerts...</td></tr></tbody></table></div></section>
<section class="card2" style="margin-top:15px"><h3>Recent Alert Summary</h3><div class="grid"><div><b id="highCount">0</b><br><span class="muted">High</span></div><div><b id="mediumCount">0</b><br><span class="muted">Medium</span></div><div><b id="lowCount">0</b><br><span class="muted">Low</span></div><div><b id="openCount">0</b><br><span class="muted">Open</span></div></div></section>
`);
async function loadRecentScams(){
    const body=document.getElementById('recentScams');
    try{const events=await apiRequest('/scam-alerts');
      body.innerHTML=events.length?events.map(x=>`<tr><td>${escapeHtml(x.title)}</td><td>${escapeHtml(x.category)}</td><td><span class="badge ${x.severity==='HIGH'?'danger':x.severity==='MEDIUM'?'warn':'safe'}">${escapeHtml(x.severity)}</span></td><td>${escapeHtml(x.status)}</td><td>${new Date(x.timestamp).toLocaleString()}</td></tr>`).join(''):'<tr><td colspan="5" class="muted">No scam alerts yet. Analyze an email to populate this list.</td></tr>';
      document.getElementById('highCount').textContent=events.filter(x=>x.severity==='HIGH').length;
      document.getElementById('mediumCount').textContent=events.filter(x=>x.severity==='MEDIUM').length;
      document.getElementById('lowCount').textContent=events.filter(x=>x.severity==='LOW').length;
      document.getElementById('openCount').textContent=events.filter(x=>x.status==='Open').length;
    }catch(e){body.innerHTML=`<tr><td colspan="5">${escapeHtml(e.message)}</td></tr>`}
}
document.getElementById('refreshScams').onclick=loadRecentScams; loadRecentScams();
document.getElementById("emailBody").addEventListener("input",()=>document.getElementById("emailCount").textContent=`${document.getElementById("emailBody").value.length} characters`);
document.getElementById("emailSample").onclick=()=>{
    document.getElementById("sender").value="security-alert@paypa1.example";
    document.getElementById("subject").value="Urgent: verify your account now";
    document.getElementById("emailBody").value="Your account will be suspended today. Verify your password and OTP immediately using the link below. Payment is required to restore access.";
    document.getElementById("emailBody").dispatchEvent(new Event("input"));
    toast("Demo scam email loaded","info")
}
;
document.getElementById("emailClear").onclick=()=>{
    document.getElementById("sender").value="";
    document.getElementById("subject").value="";
    document.getElementById("emailBody").value="";
    document.getElementById("emailBody").dispatchEvent(new Event("input"));
    document.getElementById("emailResult").innerHTML=""
}
;
document.getElementById("emailCheckForm").addEventListener("submit", async (e)=>{
    e.preventDefault();
    const result=document.getElementById("emailResult");
    const btn=document.getElementById("emailCheckBtn");
    result.innerHTML='<p class="muted">Analyzing email...</p>';
    setButtonLoading(btn,true,"Checking...");
    try{
        const data=await apiRequest("/scam-alerts/check-email",{
            method:"POST",
            body:JSON.stringify({
                sender:document.getElementById("sender").value,
                subject:document.getElementById("subject").value,
                content:document.getElementById("emailBody").value
            }
            )
        }
        );
        const badge=data.risk_level==="HIGH"?"danger":(data.risk_level==="MEDIUM"?"warn":"safe");
        const indicators=(data.indicators||[]).map(x=>`<li><b>${x.name}</b> — ${x.description}</li>`).join("");
        const indicatorBlock=indicators?"<h4>Indicators</h4><ul>"+indicators+"</ul>":"<p class=\"muted\">No major demo scam indicators detected.</p>";
        result.innerHTML=`<div class="card2"><h3>Analysis Result</h3><p><span class="badge ${badge}">${data.risk_level} RISK</span> <b>Score: ${data.risk_score}/100</b></p><p>${escapeHtml(data.verdict)}</p>${indicatorBlock}<p class="muted">${escapeHtml(data.message)}</p></div>`;
        loadRecentScams();
    }
    catch(err){
        result.innerHTML=`<p class="badge danger">${escapeHtml(err.message)}</p>`; toast(err.message,"error");
    }
    finally {
        setButtonLoading(btn,false);
    }
}
);
enhanceShell();
