import sys,time; sys.path.insert(0,"/home/claude")
import faulthandler; faulthandler.dump_traceback_later(80, exit=True)
import prompt_anonymizer as pa
from types import SimpleNamespace as NS
class Ev:
    def __init__(s,w,idx):
        bb=w.bbox(idx); s.x,s.y=bb[0]+2,bb[1]+2; s.x_root=s.y_root=0
app=pa.App(); app.geometry("1400x820+0+0"); app.update()
txt="riga uno STCPSS01 resto del testo non anonimizzato\nseconda riga normale\n"
app.add_to_list("custom",["id:STCPSS##"],raw=True)
app.inp.insert("1.0",txt); app.anonymize()
t=time.time()
while (app.busy or app.nav is None) and time.time()-t<20: app.update(); time.sleep(0.05)
app._nav_click("in", Ev(app.inp,"2.3")); print("main focus after plain click:", app.inp.tag_ranges("focus"), app.out.tag_ranges("focus"))
app._nav_click("in", Ev(app.inp,"1.12")); print("main focus on value:", len(app.inp.tag_ranges("focus"))//2)
# pcap
w=pa.PcapWindow(app); w.geometry("1100x600+0+0"); w.update()
r0=app.engine.run(txt, dict(pa.DEFAULT_OPTS, num={}), "id:STCPSS##", "")
res=NS(original=txt, text=r0.text, items=r0.items); w.result=res
for t_,x in zip(w.texts,(res.original,res.text)): t_.configure(state="normal"); t_.delete("1.0","end"); t_.insert("1.0",x)
w._highlight(res); w.update()
print("pcap state:", str(w.orig.cget("state")))
w._click(0)  # plain
w.orig.mark_set("insert","2.3"); w._click(0); print("pcap plain-click focus:", w.orig.tag_ranges("focus"))
w.orig.tag_add("sel","2.0","2.6"); w.update()
w.orig.focus_force(); w.update()
w.orig.bind("<Button-1>", lambda e: None, add="+")
w.orig.event_generate("<Control-c>"); w.update()
try: print("clipboard:", repr(app.clipboard_get()))
except Exception as e: print("clip err", e)
w.orig.tag_remove("sel","1.0","end"); app.line_focus.set(True)
w._click(0); print("pcap line mode:", w.orig.tag_ranges("focusline"), w.out.tag_ranges("focusline"))
app.line_focus.set(False); w._click(0); print("pcap off:", w.orig.tag_ranges("focusline"))
app.line_focus.set(True)
app._nav_click("in", Ev(app.inp,"2.3")); print("main line mode:", app.inp.tag_ranges("focusline"), app.out.tag_ranges("focusline"))
app.inp.tag_add("sel","2.0","2.5"); print("sel above focusline:", app.inp.tag_names("2.1")[:3])
app.inp.tag_remove("sel","1.0","end"); app._nav_click("in", Ev(app.inp,"1.12")); print("after value click, focusline gone:", app.inp.tag_ranges("focusline"))
print("cfg:", app.config_dict()["line_focus"], pa.normalize_config(app.config_dict()).get("line_focus"))
app.destroy(); print("SEL OK")
