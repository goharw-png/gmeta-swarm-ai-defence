import os, sqlite3, secrets, hashlib
from datetime import datetime, timezone
from contextlib import contextmanager
from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

DB_PATH=os.getenv("DB_PATH","gmeta_swarm.db")
ADMIN_TOKEN=os.getenv("ADMIN_TOKEN","")
app=FastAPI(title="GMETA SWARM AI DEFENCE", version="0.1.0",
            description="Authorised defensive monitoring prototype. No remote scanning or autonomous remediation.")

@contextmanager
def db():
    con=sqlite3.connect(DB_PATH)
    con.row_factory=sqlite3.Row
    try:
        yield con
        con.commit()
    finally: con.close()

def now(): return datetime.now(timezone.utc).isoformat()

def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS agents(
          id TEXT PRIMARY KEY, name TEXT NOT NULL, system_label TEXT NOT NULL,
          status TEXT NOT NULL, last_seen TEXT NOT NULL, enrolled_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS events(
          id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL,
          event_type TEXT NOT NULL, severity TEXT NOT NULL, summary TEXT NOT NULL,
          created_at TEXT NOT NULL, FOREIGN KEY(agent_id) REFERENCES agents(id)
        );
        CREATE TABLE IF NOT EXISTS approvals(
          id INTEGER PRIMARY KEY AUTOINCREMENT, event_id INTEGER NOT NULL,
          action TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
          created_at TEXT NOT NULL, reviewed_at TEXT,
          FOREIGN KEY(event_id) REFERENCES events(id)
        );
        """)
        # Demo agents are deliberately simulated; no endpoints are contacted.
        for i in range(1,6):
            aid=f"demo-agent-{i:02d}"
            c.execute("""INSERT OR IGNORE INTO agents
              (id,name,system_label,status,last_seen,enrolled_at)
              VALUES(?,?,?,?,?,?)""",
              (aid,f"Demo Defender {i}",f"Lab system {i}","online",now(),now()))

init_db()

def admin(x_admin_token: str = Header(default="")):
    if not ADMIN_TOKEN:
        raise HTTPException(503,"Set ADMIN_TOKEN in the deployment environment before using admin endpoints.")
    if not secrets.compare_digest(x_admin_token,ADMIN_TOKEN):
        raise HTTPException(401,"Missing or invalid X-Admin-Token.")
    return True

class Enroll(BaseModel):
    name: str = Field(min_length=2,max_length=80)
    system_label: str = Field(min_length=2,max_length=120)

class EventIn(BaseModel):
    agent_id: str
    event_type: str = Field(min_length=2,max_length=60)
    summary: str = Field(min_length=3,max_length=500)

def score_event(event_type, summary):
    text=(event_type+" "+summary).lower()
    # Transparent starter heuristics, not a replacement for security products.
    high_terms=("ransomware","credential theft","known malware","unauthorised admin")
    medium_terms=("repeated login failure","suspicious process","unexpected outbound","policy violation")
    if any(t in text for t in high_terms): return "high"
    if any(t in text for t in medium_terms): return "medium"
    return "low"

@app.get("/", response_class=HTMLResponse)
def dashboard():
    return HTMLResponse(DASHBOARD)

@app.get("/api/health")
def health(): return {"status":"ok","service":"GMETA SWARM AI DEFENCE","time":now()}

@app.get("/api/overview")
def overview(_=Depends(admin)):
    with db() as c:
        agents=c.execute("SELECT * FROM agents ORDER BY id").fetchall()
        events=c.execute("SELECT * FROM events ORDER BY id DESC LIMIT 30").fetchall()
        approvals=c.execute("SELECT * FROM approvals WHERE status='pending' ORDER BY id DESC").fetchall()
    return {"agents":[dict(x) for x in agents],"events":[dict(x) for x in events],
            "pending_approvals":[dict(x) for x in approvals],
            "counts":{"agents":len(agents),"events":len(events),"pending":len(approvals)}}

@app.post("/api/agents/enroll")
def enroll(data: Enroll, _=Depends(admin)):
    aid="agent-"+secrets.token_hex(8)
    with db() as c:
        c.execute("INSERT INTO agents VALUES(?,?,?,?,?,?)",
                  (aid,data.name,data.system_label,"enrolled",now(),now()))
    return {"agent_id":aid,"status":"enrolled",
            "message":"Store this ID securely; it identifies this authorised agent."}

@app.post("/api/agents/{agent_id}/heartbeat")
def heartbeat(agent_id: str, _=Depends(admin)):
    with db() as c:
        cur=c.execute("UPDATE agents SET status='online',last_seen=? WHERE id=?",(now(),agent_id))
        if cur.rowcount==0: raise HTTPException(404,"Agent not enrolled.")
    return {"status":"ok","agent_id":agent_id}

@app.post("/api/events")
def submit_event(data: EventIn, _=Depends(admin)):
    severity=score_event(data.event_type,data.summary)
    with db() as c:
        if not c.execute("SELECT 1 FROM agents WHERE id=?",(data.agent_id,)).fetchone():
            raise HTTPException(404,"Agent not enrolled.")
        cur=c.execute("INSERT INTO events(agent_id,event_type,severity,summary,created_at) VALUES(?,?,?,?,?)",
          (data.agent_id,data.event_type,severity,data.summary,now()))
        eid=cur.lastrowid
        approval_id=None
        if severity in ("high","medium"):
            cur=c.execute("INSERT INTO approvals(event_id,action,status,created_at) VALUES(?,?,?,?)",
              (eid,"Review alert and decide an authorised containment step","pending",now()))
            approval_id=cur.lastrowid
    return {"event_id":eid,"severity":severity,"approval_id":approval_id,
            "automated_action":"none","message":"Alert recorded; no system changes were made."}

@app.post("/api/approvals/{approval_id}/review")
def review(approval_id: int, decision: str, _=Depends(admin)):
    if decision not in ("approve","reject"):
        raise HTTPException(400,"decision must be approve or reject")
    with db() as c:
        row=c.execute("SELECT * FROM approvals WHERE id=?",(approval_id,)).fetchone()
        if not row: raise HTTPException(404,"Approval not found.")
        if row["status"]!="pending": raise HTTPException(409,"Already reviewed.")
        status="approved_for_human_execution" if decision=="approve" else "rejected"
        c.execute("UPDATE approvals SET status=?,reviewed_at=? WHERE id=?",(status,now(),approval_id))
    return {"approval_id":approval_id,"status":status,
            "note":"Approval records a human decision only; this prototype does not execute containment."}

DASHBOARD = r"""<!doctype html>
<html><head><meta name="viewport" content="width=device-width,initial-scale=1">
<title>GMETA SWARM AI DEFENCE</title>
<style>
body{font-family:Arial,sans-serif;background:#0b1220;color:#e8eefc;margin:0;padding:24px}
main{max-width:1100px;margin:auto}h1{margin-bottom:4px}.muted{color:#9fb0ce}
.panel{background:#131f33;border:1px solid #263754;border-radius:14px;padding:16px;margin:16px 0}
input,button{padding:11px;border-radius:8px;border:1px solid #405575;margin:4px;background:#0b1220;color:#fff}
button{background:#176b50;cursor:pointer}button.reject{background:#853c45}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.metric{font-size:28px;font-weight:bold}.row{border-top:1px solid #263754;padding:10px 0}
.tag{padding:3px 8px;border-radius:10px;background:#34445f}.high{background:#8b303c}.medium{background:#76531f}
</style></head><body><main>
<h1>GMETA SWARM AI DEFENCE</h1><div class="muted">Authorised defensive monitoring • prototype v0.1</div>
<div class="panel"><b>Admin token</b><br><input id="token" type="password" placeholder="Paste ADMIN_TOKEN" style="width:min(420px,85%)">
<button onclick="refresh()">Connect / Refresh</button><div id="msg" class="muted">Set your token to view the dashboard.</div></div>
<div class="cards">
<div class="panel">Enrolled agents<div id="agents" class="metric">—</div></div>
<div class="panel">Recorded events<div id="events" class="metric">—</div></div>
<div class="panel">Pending human reviews<div id="pending" class="metric">—</div></div>
</div>
<div class="panel"><h2>Agents</h2><div id="agentlist" class="muted">Not connected</div></div>
<div class="panel"><h2>Pending approvals</h2><div id="approvals" class="muted">Not connected</div></div>
<div class="panel"><h2>Recent security events</h2><div id="eventlist" class="muted">Not connected</div></div>
<div class="muted">This dashboard displays alerts only. It does not scan networks, block traffic, kill processes, or change endpoints.</div>
</main><script>
async function api(path,method='GET',body=null){
 const h={'X-Admin-Token':document.getElementById('token').value};
 if(body){h['Content-Type']='application/json'}
 const r=await fetch(path,{method,headers:h,body:body?JSON.stringify(body):null});
 const d=await r.json();if(!r.ok)throw Error(d.detail||'Request failed');return d;
}
async function review(id,decision){
 try{await api(`/api/approvals/${id}/review?decision=${decision}`,'POST');await refresh()}
 catch(e){document.getElementById('msg').textContent=e.message}
}
async function refresh(){
 try{
 const d=await api('/api/overview');
 agents.textContent=d.counts.agents;events.textContent=d.counts.events;pending.textContent=d.counts.pending;
 agentlist.innerHTML=d.agents.map(a=>`<div class="row">${a.name} — ${a.system_label} <span class="tag">${a.status}</span></div>`).join('');
 approvals.innerHTML=d.pending_approvals.length?d.pending_approvals.map(a=>`<div class="row">Approval #${a.id}: ${a.action}<br><button onclick="review(${a.id},'approve')">Approve for human execution</button><button class="reject" onclick="review(${a.id},'reject')">Reject</button></div>`).join(''):'No pending approvals';
 eventlist.innerHTML=d.events.map(e=>`<div class="row"><span class="tag ${e.severity}">${e.severity}</span> ${e.event_type} — ${e.summary}<br><small>${e.created_at} · ${e.agent_id}</small></div>`).join('')||'No events yet';
 msg.textContent='Connected. Dashboard refreshed.';
 }catch(e){msg.textContent=e.message}
}
</script></body></html>"""
