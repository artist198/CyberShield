requireAuth();
function layout(c){
    document.getElementById("app").innerHTML=`<div class="shell"><aside class="sidebar"><div class="brand"><span class="brand-mark" aria-hidden="true">◈</span> CYBERSHIELD</div><nav class="nav"><a href="dashboard.html">Dashboard</a><a href="web-pentest.html">Phishing Link Checker</a><a class="active" href="spam-fraud.html">Spam & Fraud</a><a href="scam-alert.html">Scam Alerts</a><a href="malicious-file.html">Malicious Files</a><a href="profile.html">Profile</a><a href="settings.html">Settings</a><a href="#" id="logout">Logout</a></nav></aside><main class="content"><div class="topbar"><div><h1>Spam & Fraud Detection</h1><span class="muted">Analyze suspicious text without sending it anywhere</span></div><span class="badge safe">● ONLINE</span></div>${c}</main></div>`;
    document.getElementById("logout").onclick=e=>{
        e.preventDefault();
        removeToken();
        location.href="login.html"
    }
}
layout(`<section class="card2"><h3>Analyze Content</h3><p class="muted">Paste an email, SMS, URL or transaction message.</p><textarea id="content" rows="7" placeholder="Paste suspicious content here..."></textarea><div class="helper-row"><span id="count" class="muted">0 characters</span><div class="actions"><button type="button" class="small-btn" id="sample">Load demo</button><button type="button" class="small-btn" id="clear">Clear</button></div></div><button id="analyze" class="btn">Analyze</button><div id="result" style="margin-top:15px"></div></section><section class="card2" style="margin-top:15px"><div class="result-head"><h3>Recent Checks</h3><button class="small-btn" id="refreshRecent">Refresh</button></div><div class="table-wrap"><table class="table"><thead><tr><th>Content</th><th>Category</th><th>Risk</th><th>Score</th><th>Time</th></tr></thead><tbody id="recentChecks"><tr><td colspan="5" class="muted">Loading recent checks...</td></tr></tbody></table></div></section>`);
async function loadRecentChecks(){
    const body=document.getElementById('recentChecks');
    try{const d=await apiRequest('/recent-activity?type=spam-fraud&limit=20');
        body.innerHTML=d.events.length?d.events.map(x=>`<tr><td>${escapeHtml(x.title)}</td><td>${escapeHtml(x.category)}</td><td><span class="badge ${x.severity==='HIGH'?'danger':x.severity==='MEDIUM'?'warn':'safe'}">${escapeHtml(x.severity)}</span></td><td>${x.score}/100</td><td>${new Date(x.timestamp).toLocaleString()}</td></tr>`).join(''):'<tr><td colspan="5" class="muted">No checks recorded yet. Analyze content to create recent activity.</td></tr>';
    }catch(e){body.innerHTML=`<tr><td colspan="5">${escapeHtml(e.message)}</td></tr>`}
}
document.getElementById('refreshRecent').onclick=loadRecentChecks;
loadRecentChecks();
const content=document.getElementById('content'),count=document.getElementById('count');
content.addEventListener('input',()=>count.textContent=`${content.value.length} characters`);
document.getElementById('sample').onclick=()=>{
    content.value='URGENT! Verify your account and payment now. Click the link immediately to avoid suspension.';
    content.dispatchEvent(new Event('input'));
    toast('Demo message loaded','info')
}
;
document.getElementById('clear').onclick=()=>{
    content.value='';
    content.dispatchEvent(new Event('input'));
    document.getElementById('result').innerHTML=''
}
;
document.getElementById('analyze').onclick=async()=>{
    const result=document.getElementById('result'),btn=document.getElementById('analyze');
    if(!content.value.trim()){
        toast('Enter content first','error');
        return
    }
    setButtonLoading(btn,true,'Analyzing...');
    try{
        const d=await apiRequest('/spam-fraud/analyze',{
            method:'POST',body:JSON.stringify({
                content:content.value
            }
            )
        }
        );
        const cls=d.risk_level==='HIGH'?'danger':d.risk_level==='MEDIUM'?'warn':'safe';
        result.innerHTML=`<div class="card2"><div class="result-head"><h3>Analysis Result</h3><span class="badge ${cls}">${escapeHtml(d.risk_level)} RISK</span></div><p><b>Score:</b> ${d.risk_score}/100</p><div class="progress"><span style="width:${Math.max(0,Math.min(100,Number(d.risk_score)||0))}%"></span></div><p><b>Category:</b> ${escapeHtml(d.category)}</p><p><b>Indicators:</b> ${escapeHtml((d.indicators||[]).join(', ')||'None')}</p><p class="muted">${escapeHtml(d.recommendation)}</p></div>`;
        toast('Analysis completed','success'); loadRecentChecks()
    }
    catch(e){
        result.innerHTML=`<p class="badge danger">${escapeHtml(e.message)}</p>`;
        toast(e.message,'error')
    }
    finally{
        setButtonLoading(btn,false)
    }
}
;
enhanceShell();
