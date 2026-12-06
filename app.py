import os, re, time, json, hmac, hashlib, secrets, sqlite3, contextlib
from pathlib import Path
from urllib.parse import parse_qsl
import httpx
from cryptography.fernet import Fernet
from itsdangerous import URLSafeTimedSerializer, BadSignature
from fastapi import FastAPI, Request, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader, select_autoescape

ROOT=Path(__file__).parent
DEMO=os.getenv('DEMO_MODE','0')=='1'
BASE=os.getenv('BASE_URL','http://localhost:8000').rstrip('/')
MAIN_TOKEN=os.getenv('MAIN_BOT_TOKEN','')
ADMIN_IDS={int(x) for x in os.getenv('ADMIN_IDS','').split(',') if x.strip().isdigit()}
SECRET=os.getenv('SESSION_SECRET','') or ('local-demo-not-for-production' if DEMO else '')
KEY=os.getenv('ENCRYPTION_KEY','') or (Fernet.generate_key().decode() if DEMO else '')
HOOK=os.getenv('WEBHOOK_SECRET','')
MEDIA=ROOT/'reviewed_media'
CATALOG={'fxsample01': {'title':'File Xtream • welcome preview','duration':8,'file':'welcome.mp4'}}
if not DEMO and (len(SECRET)<32 or not KEY or not MAIN_TOKEN or not ADMIN_IDS or not BASE.startswith('https://') or not re.fullmatch(r'[A-Za-z0-9_-]{32,256}',HOOK)):
    raise RuntimeError('Configure HTTPS BASE_URL, MAIN_BOT_TOKEN, ADMIN_IDS, SESSION_SECRET, ENCRYPTION_KEY and WEBHOOK_SECRET. See README.')
CIPHER=Fernet(KEY.encode()); SIGN=URLSafeTimedSerializer(SECRET,salt='fx-session-v1')
DB=Path(os.getenv('DB_PATH',str(ROOT/'data'/'filextream.sqlite3'))); DB.parent.mkdir(parents=True,exist_ok=True)
app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
app.mount('/static',StaticFiles(directory=ROOT/'static'),name='static')
T=Environment(loader=FileSystemLoader(ROOT/'templates'),autoescape=select_autoescape(['html']))

@contextlib.contextmanager
def db():
    c=sqlite3.connect(DB,timeout=15); c.row_factory=sqlite3.Row; c.execute('PRAGMA foreign_keys=ON'); c.execute('PRAGMA busy_timeout=15000')
    try:
        yield c; c.commit()
    except Exception:
        c.rollback(); raise
    finally: c.close()
with db() as c:
    c.executescript('''PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS owners(uid INTEGER PRIMARY KEY,name TEXT NOT NULL,slug TEXT UNIQUE NOT NULL,description TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',bot_token TEXT,bot_id INTEGER UNIQUE,bot_name TEXT,api_key TEXT,created INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS videos(id TEXT PRIMARY KEY,uid INTEGER NOT NULL REFERENCES owners(uid),code TEXT NOT NULL,title TEXT NOT NULL,duration INTEGER NOT NULL DEFAULT 0,embed TEXT,status TEXT NOT NULL DEFAULT 'draft',views INTEGER NOT NULL DEFAULT 0,UNIQUE(uid,code));
    CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY,video_id TEXT NOT NULL REFERENCES videos(id),reason TEXT NOT NULL,created INTEGER NOT NULL,resolved INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,actor INTEGER,action TEXT NOT NULL,target TEXT NOT NULL,created INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS limits(k TEXT PRIMARY KEY,window INTEGER NOT NULL,count INTEGER NOT NULL);''')

def one(sql,args=()):
    with db() as c: return c.execute(sql,args).fetchone()
def allrows(sql,args=()):
    with db() as c: return c.execute(sql,args).fetchall()
def audit(c,uid,action,target): c.execute('INSERT INTO audit(actor,action,target,created) VALUES(?,?,?,?)',(uid,action,str(target),int(time.time())))
def limit(key,n=10,seconds=60):
    now=int(time.time()); window=now//seconds
    with db() as c:
        c.execute('INSERT INTO limits VALUES(?,?,1) ON CONFLICT(k) DO UPDATE SET count=CASE WHEN window=excluded.window THEN count+1 ELSE 1 END,window=excluded.window',(key,window))
        if c.execute('SELECT count FROM limits WHERE k=?',(key,)).fetchone()[0]>n: raise HTTPException(429,'Too many requests. Try again shortly.')
def uid_for(r):
    try: return int(SIGN.loads(r.cookies.get('fx_session',''),max_age=86400)['uid'])
    except (BadSignature,KeyError,ValueError,TypeError): return None
def admin(uid): return uid in ADMIN_IDS or (DEMO and uid==9001)
def owner(uid): return one('SELECT * FROM owners WHERE uid=?',(uid,)) if uid else None
def csrf(r):
    if r.cookies.get('fx_csrf'): return r.cookies['fx_csrf']
    return secrets.token_urlsafe(32)
def render(r,view,**kw):
    uid=uid_for(r); token=csrf(r)
    html=T.get_template('index.html').render(view=view,uid=uid,admin=admin(uid),owner=owner(uid),csrf=token,demo=DEMO,base=BASE,**kw)
    resp=HTMLResponse(html); resp.set_cookie('fx_csrf',token,httponly=True,secure=not DEMO,samesite='lax',max_age=86400); return resp
def redirect(path): return RedirectResponse(path,status_code=303)
def login_response(uid):
    resp=JSONResponse({'ok':True}); resp.set_cookie('fx_session',SIGN.dumps({'uid':uid}),httponly=True,secure=not DEMO,samesite='lax',max_age=86400); return resp
def guard(r,token,role='user'):
    uid=uid_for(r)
    if not token or not hmac.compare_digest(token,r.cookies.get('fx_csrf','')): raise HTTPException(403,'Invalid request token. Reload the page.')
    if uid is None: raise HTTPException(401,'Open the platform from the main Telegram bot first.')
    if role=='admin' and not admin(uid): raise HTTPException(403,'Admin access required.')
    if role=='owner' and (not owner(uid) or owner(uid)['status']!='approved'): raise HTTPException(403,'Approved application required.')
    return uid
def seal(s): return CIPHER.encrypt(s.encode()).decode()
def unseal(s): return CIPHER.decrypt(s.encode()).decode()
def validate_init(data,token):
    if len(data)>20000: raise ValueError()
    pairs=parse_qsl(data,keep_blank_values=True,strict_parsing=True)
    if len(dict(pairs))!=len(pairs): raise ValueError()
    fields=dict(pairs); given=fields.pop('hash','')
    check='\n'.join(f'{k}={v}' for k,v in sorted(fields.items()))
    secret=hmac.new(b'WebAppData',token.encode(),hashlib.sha256).digest()
    expected=hmac.new(secret,check.encode(),hashlib.sha256).hexdigest()
    age=time.time()-int(fields['auth_date'])
    if not hmac.compare_digest(given,expected) or not -60<=age<=600: raise ValueError()
    return int(json.loads(fields['user'])['id'])

def telegram(token,method,body=None):
    try:
        with httpx.Client(timeout=12,follow_redirects=False) as cli:
            res=cli.post(f'https://api.telegram.org/bot{token}/{method}',json=body or {}).json()
        if res.get('ok') is not True: raise ValueError()
        return res['result']
    except Exception: raise HTTPException(502,'Telegram rejected the request or is unavailable. Check the token and settings.') from None

@app.middleware('http')
async def headers(r,call_next):
    response=await call_next(r)
    response.headers['X-Content-Type-Options']='nosniff'; response.headers['Referrer-Policy']='no-referrer'
    response.headers['Permissions-Policy']='camera=(), microphone=(), geolocation=()'
    response.headers['Content-Security-Policy']="default-src 'self'; script-src 'self' https://telegram.org; style-src 'self'; img-src 'self' data:; frame-src 'none'; media-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'self' https://web.telegram.org https://*.telegram.org"
    if not r.url.path.startswith('/static/'): response.headers['Cache-Control']='no-store'
    return response
@app.exception_handler(HTTPException)
async def errors(r,e):
    if r.url.path.startswith('/api/') or r.url.path=='/telegram/webhook': return JSONResponse({'error':e.detail},status_code=e.status_code)
    resp=render(r,'error',message=e.detail); resp.status_code=e.status_code; return resp
@app.get('/health')
def health(): return {'status':'ok'}
@app.get('/')
def home(r:Request): return render(r,'home')
@app.get('/policies/{kind}')
def policies(r:Request,kind:str):
    if kind not in ('content','privacy','terms'): raise HTTPException(404,'Not found.')
    return render(r,'policies',kind=kind)
@app.post('/api/auth')
async def auth(r:Request):
    limit('auth:'+str(r.client.host if r.client else 'unknown'),30)
    try:
        data=await r.json(); uid=validate_init(data['initData'],MAIN_TOKEN) if MAIN_TOKEN else None
        if not uid: raise ValueError()
    except Exception: raise HTTPException(401,'Telegram authentication failed. Reopen the main bot Mini App.') from None
    return login_response(uid)
@app.post('/demo/login/{role}')
def demo_login(r:Request,role:str,token:str=Form(...)):
    if not DEMO: raise HTTPException(404,'Not found')
    if not token or not hmac.compare_digest(token,r.cookies.get('fx_csrf','')): raise HTTPException(403,'Reload the page.')
    resp=redirect('/admin' if role=='admin' else '/dashboard'); resp.set_cookie('fx_session',SIGN.dumps({'uid':9001 if role=='admin' else 9002}),httponly=True,samesite='lax',max_age=86400); return resp
@app.post('/logout')
def logout(r:Request,token:str=Form(...)):
    guard(r,token); resp=redirect('/'); resp.delete_cookie('fx_session'); return resp
@app.get('/apply')
def apply_page(r:Request): return render(r,'apply')
@app.post('/apply')
def apply(r:Request,token:str=Form(...),name:str=Form(...),slug:str=Form(...),description:str=Form(...),rights:str=Form(...)):
    uid=guard(r,token); limit(f'apply:{uid}',5,3600)
    if not re.fullmatch('[a-z0-9][a-z0-9-]{2,31}',slug) or not 2<=len(name.strip())<=60 or not 10<=len(description.strip())<=600 or rights!='yes': raise HTTPException(400,'Check application fields and confirm content rights.')
    if owner(uid): raise HTTPException(409,'An application already exists.')
    try:
        with db() as c: c.execute('INSERT INTO owners(uid,name,slug,description,created) VALUES(?,?,?,?,?)',(uid,name.strip(),slug,description.strip(),int(time.time()))); audit(c,uid,'apply',uid)
    except sqlite3.IntegrityError: raise HTTPException(409,'This workspace slug is already taken.') from None
    return redirect('/dashboard')
@app.get('/dashboard')
def dashboard(r:Request):
    uid=uid_for(r); o=owner(uid)
    return render(r,'dashboard',videos=allrows('SELECT * FROM videos WHERE uid=? ORDER BY rowid DESC',(uid,)) if o and o['status']=='approved' else [])
@app.post('/connect/savefiles')
def connect_api(r:Request,token:str=Form(...)):
    guard(r,token,'owner')
    raise HTTPException(409,'External storage is paused pending provider safety and playback validation.')
@app.post('/connect/bot')
def connect_bot(r:Request,token:str=Form(...),bot_token:str=Form(...)):
    uid=guard(r,token,'owner'); limit(f'bot:{uid}',8,3600); bt=bot_token.strip(); o=owner(uid)
    if DEMO: raise HTTPException(400,'Live bot connections are disabled in demo mode.')
    if not re.fullmatch(r'\d{5,20}:[A-Za-z0-9_-]{20,100}',bt) or bt==MAIN_TOKEN: raise HTTPException(400,'Enter a separate valid bot token.')
    info=telegram(bt,'getMe'); bid=int(info['id']); other=one('SELECT uid FROM owners WHERE bot_id=?',(bid,))
    if other and other['uid']!=uid: raise HTTPException(409,'Bot is already connected to another workspace.')
    if o['bot_id'] and o['bot_id']!=bid: raise HTTPException(409,'Disconnect the current bot before connecting another.')
    telegram(bt,'setChatMenuButton',{'menu_button':{'type':'web_app','text':'Watch videos','web_app':{'url':BASE+'/library/'+o['slug']}}})
    with db() as c: c.execute('UPDATE owners SET bot_token=?,bot_id=?,bot_name=? WHERE uid=?',(seal(bt),bid,info['username'],uid)); audit(c,uid,'connect_bot',bid)
    return redirect('/dashboard')
@app.post('/disconnect/bot')
def disconnect_bot(r:Request,token:str=Form(...)):
    uid=guard(r,token,'owner'); o=owner(uid)
    if o['bot_token'] and not DEMO: telegram(unseal(o['bot_token']),'setChatMenuButton',{'menu_button':{'type':'default'}})
    with db() as c: c.execute('UPDATE owners SET bot_token=NULL,bot_id=NULL,bot_name=NULL WHERE uid=?',(uid,)); audit(c,uid,'disconnect_bot',uid)
    return redirect('/dashboard')
@app.post('/sync')
def sync(r:Request,token:str=Form(...)):
    uid=guard(r,token,'owner'); limit(f'sync:{uid}',10,60)
    with db() as c:
        for code,v in CATALOG.items():
            if not (MEDIA/v['file']).is_file(): continue
            c.execute('INSERT OR IGNORE INTO videos(id,uid,code,title,duration) VALUES(?,?,?,?,?)',(secrets.token_urlsafe(12),uid,code,v['title'],v['duration']))
        audit(c,uid,'import_curated',uid)
    return redirect('/dashboard')
@app.post('/video/{vid}/submit')
def submit(r:Request,vid:str,token:str=Form(...),rights:str=Form(...)):
    uid=guard(r,token,'owner'); limit(f'submit:{uid}',30,60)
    v=one('SELECT * FROM videos WHERE id=? AND uid=?',(vid,uid))
    if not v: raise HTTPException(404,'Video not found.')
    if rights!='yes' or v['code'] not in CATALOG: raise HTTPException(400,'Only reviewed catalog items are eligible.')
    with db() as c:
        c.execute("UPDATE videos SET embed=NULL,status='review' WHERE id=? AND uid=?",(vid,uid)); audit(c,uid,'submit_video',vid)
    return redirect('/dashboard')
@app.post('/video/{vid}/unpublish')
def unpublish(r:Request,vid:str,token:str=Form(...)):
    uid=guard(r,token,'owner')
    with db() as c: c.execute("UPDATE videos SET status='draft' WHERE id=? AND uid=?",(vid,uid)); audit(c,uid,'unpublish',vid)
    return redirect('/dashboard')
@app.get('/admin')
def admin_page(r:Request):
    if not admin(uid_for(r)): raise HTTPException(403,'Admin access required.')
    return render(r,'admin',owners=allrows('SELECT uid,name,slug,description,status,bot_name FROM owners ORDER BY created DESC'),reviews=allrows('SELECT v.*,o.name FROM videos v JOIN owners o ON v.uid=o.uid WHERE v.status IN (\'review\',\'published\') ORDER BY v.rowid DESC'),reports=allrows('SELECT r.*,v.title FROM reports r JOIN videos v ON v.id=r.video_id WHERE resolved=0 ORDER BY r.created DESC'),logs=allrows('SELECT * FROM audit ORDER BY id DESC LIMIT 20'))
@app.post('/admin/owner/{target}/{decision}')
def decide_owner(r:Request,target:int,decision:str,token:str=Form(...)):
    uid=guard(r,token,'admin')
    if decision not in ('approved','rejected','suspended'): raise HTTPException(400,'Invalid decision.')
    with db() as c:
        c.execute('UPDATE owners SET status=? WHERE uid=?',(decision,target))
        if decision!='approved': c.execute("UPDATE videos SET status='draft' WHERE uid=?",(target,))
        audit(c,uid,decision,target)
    return redirect('/admin')
@app.post('/admin/video/{vid}/{decision}')
def decide_video(r:Request,vid:str,decision:str,token:str=Form(...)):
    uid=guard(r,token,'admin'); v=one('SELECT * FROM videos WHERE id=?',(vid,))
    if not v or decision not in ('published','rejected'): raise HTTPException(400,'Invalid video or decision.')
    o=owner(v['uid'])
    if decision=='published':
        if one('SELECT id FROM reports WHERE video_id=? AND resolved=0',(vid,)): raise HTTPException(409,'Resolve open reports before republishing.')
        if o['status']!='approved' or v['status']!='review' or v['code'] not in CATALOG or not (MEDIA/CATALOG[v['code']]['file']).is_file(): raise HTTPException(400,'Video is not ready for approval.')
    with db() as c: c.execute('UPDATE videos SET status=? WHERE id=?',(decision,vid)); audit(c,uid,decision,vid)
    return redirect('/admin')
@app.get('/library/{slug}')
def library(r:Request,slug:str):
    o=one("SELECT name,slug,uid FROM owners WHERE slug=? AND status='approved'",(slug,))
    if not o: raise HTTPException(404,'Library unavailable.')
    return render(r,'library',brand=o,videos=[v for v in allrows("SELECT * FROM videos WHERE uid=? AND status='published' ORDER BY rowid DESC",(o['uid'],)) if v['code'] in CATALOG])
def published(vid): return one("SELECT v.*,o.name,o.slug FROM videos v JOIN owners o ON v.uid=o.uid WHERE v.id=? AND v.status='published' AND o.status='approved'",(vid,))
@app.get('/watch/{vid}')
def watch(r:Request,vid:str):
    v=published(vid)
    if not v: raise HTTPException(404,'Video unavailable.')
    if v['code'] not in CATALOG: raise HTTPException(404,'Video unavailable.')
    with db() as c: c.execute('UPDATE videos SET views=views+1 WHERE id=?',(vid,))
    return render(r,'watch',video=v)
@app.get('/media/{vid}')
def media(vid:str):
    v=published(vid)
    if not v or v['code'] not in CATALOG: raise HTTPException(404,'Video unavailable.')
    path=MEDIA/CATALOG[v['code']]['file']
    if not path.is_file(): raise HTTPException(404,'Media unavailable.')
    return FileResponse(path,media_type='video/mp4')
@app.get('/admin/preview/{vid}')
def admin_preview(r:Request,vid:str):
    if not admin(uid_for(r)): raise HTTPException(403,'Admin access required.')
    v=one('SELECT * FROM videos WHERE id=?',(vid,))
    if not v or v['code'] not in CATALOG: raise HTTPException(404,'Video unavailable.')
    return FileResponse(MEDIA/CATALOG[v['code']]['file'],media_type='video/mp4')
@app.post('/report/{vid}')
def report(r:Request,vid:str,token:str=Form(...),reason:str=Form(...)):
    if not token or not hmac.compare_digest(token,r.cookies.get('fx_csrf','')): raise HTTPException(403,'Reload the page.')
    limit('report:'+str(r.client.host if r.client else 'unknown'),5,3600)
    if not published(vid) or reason not in ('Copyright','Inappropriate content','Privacy','Other'): raise HTTPException(400,'Invalid report.')
    with db() as c:
        c.execute('INSERT INTO reports(video_id,reason,created) VALUES(?,?,?)',(vid,reason,int(time.time())))
        c.execute("UPDATE videos SET status='review' WHERE id=?",(vid,))
        audit(c,uid_for(r),'report_hold',vid)
    return render(r,'message',message='Report submitted. Thank you.')
@app.post('/admin/report/{rid}/resolve')
def resolve(r:Request,rid:int,token:str=Form(...)):
    uid=guard(r,token,'admin')
    with db() as c: c.execute('UPDATE reports SET resolved=1 WHERE id=?',(rid,)); audit(c,uid,'resolve_report',rid)
    return redirect('/admin')
@app.post('/telegram/webhook')
async def webhook(r:Request):
    if DEMO or not hmac.compare_digest(r.headers.get('X-Telegram-Bot-Api-Secret-Token',''),HOOK): raise HTTPException(403,'Forbidden')
    update=await r.json(); msg=update.get('message',{}); chat=msg.get('chat',{})
    if chat.get('type')=='private' and str(msg.get('text','')).split(' ')[0] in ('/start','/help'):
        telegram(MAIN_TOKEN,'sendMessage',{'chat_id':chat['id'],'text':'Welcome to File Xtream. Open your workspace to apply or manage your video library.','reply_markup':{'inline_keyboard':[[{'text':'Open File Xtream','web_app':{'url':BASE+'/'}}]]}})
    return {'ok':True}
