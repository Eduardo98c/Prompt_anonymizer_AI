import sys,time; sys.path.insert(0,"/home/claude")
import faulthandler; faulthandler.dump_traceback_later(80, exit=True)
import prompt_anonymizer as pa
from types import SimpleNamespace as NS
from tkinter import messagebox
messagebox.showinfo=lambda *a,**k: None; messagebox.showwarning=lambda *a,**k: None
app=pa.App(); app.geometry("1300x800+0+0"); app.update()
w=pa.PcapWindow(app); w.geometry("1100x600+0+0"); w.update()
src="host A mail mario.rossi@acme.it stop\nSTCPSS01 ok\n"
r0=app.engine.run(src, dict(pa.DEFAULT_OPTS, num={}), "id:STCPSS##", "")
leaky=r0.text+"\nresiduo: giulia.verdi@altra.it\n"
res=NS(original=src, text=leaky, items=r0.items, opts={}); w.result=res
for t,x in zip(w.texts,(src,leaky)): t.configure(state="normal"); t.delete("1.0","end"); t.insert("1.0",x)
w._highlight(res)
calls=[]
class FakeDlg(pa.tk.Toplevel):
    def __init__(s, master, findings, trunc, notes, can, label, **k):
        super().__init__(master); s.result=DEC[0]; calls.append((len(findings), can, label, master.active)); s.after(10,s.destroy)
pa.VerifyDialog=FakeDlg
DEC=["cancel"]
w.regenerate=lambda *a,**k: calls.append("REGEN")
# 1) explicit verify
w.verify(); print("verify ->", calls[-1])
# 2) copy guarded, user cancels -> clipboard unchanged
app.verify_on.set(True); app.clipboard_clear(); app.clipboard_append("old")
w.copy(); print("copy cancel -> clip:", app.clipboard_get(), calls[-1])
DEC[0]="proceed"; w.copy(); print("copy proceed -> clip has residuo:", "giulia.verdi" in app.clipboard_get())
DEC[0]="rerun"; w.verify(); print("rerun ->", calls[-1])
# 3) guard off
app.verify_on.set(False); n=len(calls); app.clipboard_clear(); w.copy(); print("guard off, no dialog:", len(calls)==n)
# 4) review window
w.open_review(); w.update(); print("review:", type(w.review_win).__name__, w.review_win.winfo_exists())
# 5) add_to_list via review/verify
print("add_to_list:", w.add_to_list("custom",["giulia.verdi@altra.it"]), "|", w.list_w["custom"].get("1.0","end").split()[:2])
app.destroy(); print("PCAP VERIFY OK")
