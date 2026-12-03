requireAuth();
function layout(c){
    document.getElementById("app").innerHTML=`<div class="shell"><aside class="sidebar"><div class="brand"><span class="brand-mark" aria-hidden="true">◈</span> CYBERSHIELD</div><nav class="nav"><a href="dashboard.html">Dashboard</a><a href="web-pentest.html">Phishing Link Checker</a><a href="spam-fraud.html">Spam & Fraud</a><a href="scam-alert.html">Scam Alerts</a><a class="active" href="malicious-file.html">Malicious Files</a><a href="profile.html">Profile</a><a href="settings.html">Settings</a><a href="#" id="logout">Logout</a></nav></aside><main class="content"><div class="topbar"><div><h1>Malicious File Detection</h1><span class="muted">Safe demo analysis — files are never executed</span></div><span class="badge safe">● ONLINE</span></div>${c}</main></div>`;
    document.getElementById("logout").onclick=e=>{
        e.preventDefault();
        removeToken();
        location.href="login.html"
    }
}
layout(`<section class="card2"><h3>Defensive File Analysis</h3><p class="muted">Choose a file. Demo mode checks the filename only; the file is never executed.</p><input id="file" type="file"><div id="fileMeta" class="muted" style="margin-top:8px"></div><div class="actions"><button id="scan" type="button" class="btn">Scan File</button><button id="clearFile" type="button" class="small-btn">Clear</button></div><div id="result" style="margin-top:15px"></div></section><section class="card2" style="margin-top:15px"><div class="result-head"><h3>Recent File Scans</h3><button class="small-btn" id="refreshScans">Refresh</button></div><div class="table-wrap"><table class="table"><thead><tr><th>File</th><th>Verdict</th><th>Risk</th><th>Status</th><th>Time</th></tr></thead><tbody id="recentFileScans"><tr><td colspan="5" class="muted">Loading recent scans...</td></tr></tbody></table></div></section>`);
async function loadRecentFileScans(){const body=document.getElementById('recentFileScans');try{const d=await apiRequest('/recent-activity?type=malicious-file&limit=20');body.innerHTML=d.events.length?d.events.map(x=>`<tr><td>${escapeHtml(x.title)}</td><td><span class="badge ${x.severity==='HIGH'?'danger':'safe'}">${x.severity==='HIGH'?'SUSPICIOUS':'CLEAN'}</span></td><td>${x.score}/100</td><td>${escapeHtml(x.status)}</td><td>${new Date(x.timestamp).toLocaleString()}</td></tr>`).join(''):'<tr><td colspan="5" class="muted">No file scans yet. Scan a file to populate this list.</td></tr>';}catch(e){body.innerHTML=`<tr><td colspan="5">${escapeHtml(e.message)}</td></tr>`}}
document.getElementById('refreshScans').onclick=loadRecentFileScans;loadRecentFileScans();
const file=document.getElementById('file'),meta=document.getElementById('fileMeta');
file.addEventListener('change',()=>{
    const f=file.files[0];meta.textContent=f?`${f.name} · ${(f.size/1024).toFixed(1)} KB · ${f.type||'unknown type'}`:''
}
);
document.getElementById('clearFile').onclick=()=>{
    file.value='';
    meta.textContent='';
    document.getElementById('result').innerHTML=''
}
;
document.getElementById('scan').onclick=async()=>{
    const f=file.files[0],result=document.getElementById('result'),btn=document.getElementById('scan');
    if(!f){
        toast('Select a file first','error');
        return
    }
    setButtonLoading(btn,true,'Scanning...');
    const fd=new FormData();
    fd.append('file',f);
    try{
        const d=await fetch(API_BASE_URL+'/malware/scan',{
            method:'POST',headers:{
                Authorization:'Bearer '+getToken()
            }
            ,body:fd
        }
        ).then(async r=>{
            const x=await r.json();if(!r.ok)throw new Error(x.message||'Scan failed');return x
        }
        );
        const cls=d.verdict==='SUSPICIOUS'?'danger':'safe';
        result.innerHTML=`<div class="card2"><div class="result-head"><h3>Scan Result</h3><span class="badge ${cls}">${escapeHtml(d.verdict)}</span></div><p><b>File:</b> ${escapeHtml(d.filename)}</p><p><b>Risk:</b> ${d.risk_score}/100</p><p><b>Detections:</b> ${escapeHtml((d.detections||[]).join(', ')||'None')}</p><p class="muted">${escapeHtml(d.message)}</p></div>`;
        toast('File analysis completed','success');loadRecentFileScans()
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
