import sys,os,time; sys.path.insert(0,"/home/claude")
import faulthandler; faulthandler.dump_traceback_later(150, exit=True)
import prompt_anonymizer as pa
from tkinter import messagebox, filedialog
messagebox.askyesno=lambda *a,**k: False; messagebox.showinfo=lambda *a,**k: None
class Ev:  # fake event at text index
    def __init__(s,w,idx):
        bb=w.bbox(idx); s.x,s.y=bb[0]+2,bb[1]+2; s.x_root=s.y_root=0
app=pa.App(); app.geometry("1400x820+0+0"); app.update()
app.add_to_list("custom",["id:STCPSS##"],raw=True)
line="2026-01-01 login utente STCPSS01 da 10.1.2.3 mail mario.rossi@acme.it ok\n"
# ---- small text (nav) ----
app.inp.insert("1.0", line*50); app.anonymize()
t=time.time()
while (app.busy or app.nav is None) and time.time()-t<20: app.update(); time.sleep(0.05)
i=app.inp.search("STCPSS01","1.0"); app.inp.see(i); app.update()
app._nav_click("in", Ev(app.inp,i)); print("small:", app.status.get()[:90], bool(app.out.tag_ranges("focus")))
# ---- large text (ix) ----
app.clear(); app.inp.insert("1.0", line*30000)  # 2MB > LARGE_TEXT
app.anonymize()
t=time.time()
while (app.busy or app._ix_ready() is None) and time.time()-t<60: app.update(); time.sleep(0.05)
print("ix ready:", app._ix_ready() is not None)
i=app.inp.search("STCPSS01","3.0"); app.inp.see(i); app.update()
app._nav_click("in", Ev(app.inp,i)); print("large click in :", app.status.get()[:100], "| focus out:", bool(app.out.tag_ranges("focus")))
j=app.out.search("@example.com","5.0"); 
app.out.see(j); app.update()
app._nav_click("out", Ev(app.out,f"{j}-3c")); print("large click out:", app.status.get()[:100], "| focus in:", app.inp.tag_ranges("focus")[:1])
app._nav_click("in", Ev(app.inp,"2.0")) ; print("line fallback focus:", app.inp.tag_ranges("focus")[:2])
app._nav_step(1); print("F3:", app.status.get()[:80]); app._nav_step(1); print("F3:", app.status.get()[:80]); app._nav_step(-1); print("S-F3:", app.status.get()[:80])
print("ctx value:", app._ctx_value("in", Ev(app.inp,i)))
# ---- pcap window ----
w=pa.PcapWindow(app); w.update()
from types import SimpleNamespace as NS
src="a STCPSS01 b mario.rossi@x.it c\nSTCPSS02\n"
r0=app.engine.run(src, dict(pa.DEFAULT_OPTS, num={}), "id:STCPSS##", "")
res=NS(original=src, text=r0.text, items=r0.items)
w.result=res
for t_,txt in zip(w.texts,(res.original,res.text)): t_.delete("1.0","end"); t_.insert("1.0",txt)
w._highlight(res); w.update()
w._step(1); print("pcap F3:", w.status.get()[:80]); w._step(1); print("pcap F3:", w.status.get()[:80]); w._step(-1); print("pcap S-F3:", w.status.get()[:80])
w.orig.mark_set("insert","1.4"); w._click(0); print("pcap click:", w.status.get()[:80])
app.destroy(); print("ALIGN OK")
