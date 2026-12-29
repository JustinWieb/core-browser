"""Private, bounded browser milestones. Frames never enter model context or shared files.
(Page images the model sees are browser_check_look's bot-check box and browser_look's viewport with
secret fields covered, ct_browser_tools and ct_browser_page; never these frames.)"""
from __future__ import annotations
import asyncio
import base64
import hashlib
import sqlite3
import secrets
import time
from pathlib import Path

# Do not capture forms, embedded content, sign-in, payment or credential screens.
# Check again after capture: a navigation or newly opened challenge invalidates the frame.
SAFE_PAGE = r'''(() => {
 const url = location.href;
 const text = (document.body?.innerText || '').slice(0,100000);
 let signature = 2166136261;
 for (let i=0;i<text.length;i++) signature=Math.imul(signature ^ text.charCodeAt(i),16777619);
 // Embedded content is withheld (a card form is usually a payment provider's frame), except the
 // help-chat, captcha and video widgets most sites carry, which would otherwise mean no preview at all.
 const widget = /(^|\.)(intercom\.io|intercomcdn\.com|zendesk\.com|zdassets\.com|drift\.com|driftt\.com|hubspot\.com|hs-scripts\.com|crisp\.chat|tawk\.to|livechatinc\.com|google\.com|gstatic\.com|recaptcha\.net|hcaptcha\.com|doubleclick\.net|googletagmanager\.com|youtube\.com|youtube-nocookie\.com|vimeo\.com|facebook\.com|twitter\.com|x\.com|linkedin\.com)$/i;
 const shownFrame = [...document.querySelectorAll('iframe,frame')].some(f => {
   const box = f.getBoundingClientRect();
   if (box.width < 2 || box.height < 2) return false;
   let host = '';
   try { host = new URL(f.getAttribute('src') || 'about:blank', location.href).hostname; } catch (e) { return true; }
   return !(host && widget.test(host));
 });
 const sensitive = /login|sign.?in|auth|password|checkout|payment|billing|recovery|verify|verification/i.test(location.pathname)
   || shownFrame
   || !!document.querySelector('input:not([type="hidden"]):not([type="search"]),textarea,[contenteditable="true"]')
   || /verification code|recovery code|credit card|card number|routing number|secret key|billing address/i.test(text);
 return {url, signature, safe: !sensitive && document.readyState === 'complete' && text.trim().length >= 20};
})()'''

class Activity:
    def __init__(self, path: Path, clock=time.time):
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.db=sqlite3.connect(path);path.chmod(0o600);self.clock=clock
        self.db.execute('create table if not exists browser_milestones (id integer primary key, conversation text not null, at real not null, text text not null, image blob, digest text)')
        self.db.execute('create table if not exists browser_evidence (id text primary key, conversation text not null, at real not null, image blob not null)')
        self.locks={}
    def add(self, conversation, text, image=None):
        text=str(text)[:500]
        last=self.db.execute('select text,at,digest from browser_milestones where conversation=? order by id desc limit 1',(conversation,)).fetchone()
        digest=hashlib.sha256(image).hexdigest() if image else None
        if last and last[0]==text and (not image or last[2]==digest):return
        with self.db:
            self.db.execute('insert into browser_milestones(conversation,at,text,image,digest) values(?,?,?,?,?)',(conversation,self.clock(),text,image,digest))
            # A bounded recent history, not an unbounded video archive. Metadata and frames
            # have the same ownership and lifetime; no filesystem paths are exposed.
            self.db.execute('delete from browser_milestones where conversation=? and id not in (select id from browser_milestones where conversation=? order by id desc limit 40)',(conversation,conversation))
    def entries(self, conversation):
        return [{'id':r[0],'at':r[1],'text':r[2],'hasImage':bool(r[3])} for r in self.db.execute('select id,at,text,image is not null from browser_milestones where conversation=? order by id',(conversation,))]
    def image(self, conversation, ident):
        row=self.db.execute('select image from browser_milestones where conversation=? and id=?',(conversation,ident)).fetchone()
        return row[0] if row else None
    async def capture(self, ctx, label='Browser page updated'):
        lock=self.locks.setdefault(ctx.key,asyncio.Lock())
        if lock.locked():return
        async with lock:
            try:
                if ctx.owner_holds() or ctx.owner.credentials.public(ctx):return
                tab=ctx.active_tab()
                if tab is None or not ctx.running:return
                before=await asyncio.wait_for(ctx.agent_eval(SAFE_PAGE),3)
                if not isinstance(before,dict) or not before.get('safe'):return
                last=self.db.execute('select at,digest from browser_milestones where conversation=? and image is not null order by id desc limit 1',(ctx.key,)).fetchone()
                if last and self.clock()-last[0]<10:return
                shot=await asyncio.wait_for(ctx.owner.send('Page.captureScreenshot',{'format':'jpeg','quality':55,'captureBeyondViewport':False},session=tab.session_id),3)
                after=await asyncio.wait_for(ctx.agent_eval(SAFE_PAGE),3)
                if after!=before or ctx.active_tab() is not tab or ctx.owner_holds() or ctx.owner.credentials.public(ctx):return
                data=base64.b64decode(shot.get('data',''),validate=True)
                if len(data)>400_000 or not data.startswith(b'\xff\xd8\xff'):return
                if last and last[1]==hashlib.sha256(data).hexdigest():return
                self.add(ctx.key,label,data)
            except Exception:
                # Screenshot failure must never change an agent action or expose page content.
                return

    def evidence_image(self, conversation, ident):
        row=self.db.execute('select image from browser_evidence where conversation=? and id=?',(conversation,ident)).fetchone()
        return row[0] if row else None

    async def capture_evidence(self, ctx):
        """An explicit private receipt, independent of throttled/rolling activity thumbnails."""
        async with self.locks.setdefault(ctx.key, asyncio.Lock()):
            try:
                if ctx.owner_holds() or ctx.owner.credentials.public(ctx): return None
                tab=ctx.active_tab()
                if tab is None or not ctx.running: return None
                # A loaded DOM can precede compositor paint in a headless background tab.
                await asyncio.wait_for(ctx.owner.send('Page.bringToFront', session=tab.session_id),3)
                await asyncio.wait_for(ctx.agent_eval('new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))'),3)
                before=await asyncio.wait_for(ctx.agent_eval(SAFE_PAGE),3)
                if not isinstance(before,dict) or not before.get('safe') or not str(before.get('url','')).startswith('https://'): return None
                shot=await asyncio.wait_for(ctx.owner.send('Page.captureScreenshot',{'format':'jpeg','quality':65,'captureBeyondViewport':False},session=tab.session_id),3)
                after=await asyncio.wait_for(ctx.agent_eval(SAFE_PAGE),3)
                if after!=before or ctx.active_tab() is not tab or ctx.owner_holds() or ctx.owner.credentials.public(ctx): return None
                data=base64.b64decode(shot.get('data',''),validate=True)
                if len(data)>400_000 or not data.startswith(b'\xff\xd8\xff'): return None
                ident=secrets.token_hex(16); at=self.clock()
                with self.db:
                    self.db.execute('insert into browser_evidence values(?,?,?,?)',(ident,ctx.key,at,data))
                    self.db.execute('delete from browser_evidence where conversation=? and id not in (select id from browser_evidence where conversation=? order by at desc,rowid desc limit 20)',(ctx.key,ctx.key))
                return {'id':ident,'at':at}
            except Exception:
                return None
