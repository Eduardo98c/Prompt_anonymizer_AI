import sys,os,time; sys.path.insert(0,"/home/claude")
import faulthandler; faulthandler.dump_traceback_later(170, exit=True)
import prompt_anonymizer as pa
from tkinter import messagebox, filedialog
messagebox.askyesno=lambda *a,**k: False
messagebox.showinfo=lambda *a,**k: None
messagebox.askyesnocancel=lambda *a,**k: False
line="2026-01-01 login utente STCPSS01 da 10.1.2.3 mail mario.rossi@acme.it sessione xs4521 ok\n"
open("/tmp/big_id.txt","w").write(line*280000)
print("size MB", os.path.getsize("/tmp/big_id.txt")/1e6)
app=pa.App(); app.geometry("1400x820+0+0"); app.update()
app.add_to_list("custom",["id:STCPSS##","id:xs#+"],raw=True)
filedialog.askopenfilename=lambda *a,**k:"/tmp/big_id.txt"
app.open_file()
seen=[]; t=time.time()
while time.time()-t<120:
    app.update()
    if app._tc_on: seen.append(app.tc_pct.cget("text"))
    if not app.busy and app.inp.index("end-1c")!="1.0": break
    time.sleep(0.05)
print("load pct seen:", seen[:2], seen[len(seen)//2], seen[-1], "| status:", app.status.get()[:80])
t0=time.time(); app.anonymize()
seen=[]; 
while time.time()-t0<150:
    app.update()
    if app._tc_on: seen.append((app.tc_pct.cget("text"), app.tc_time.cget("text")))
    if not app.busy and app.out.index("end-1c")!="1.0": break
    time.sleep(0.05)
print("anon seen:", seen[1:2], seen[len(seen)//2:len(seen)//2+1], seen[-1:], "took", round(time.time()-t0,1))
print("status:", app.status.get()[:160])
print("tags in/out:", {g:(len(app.inp.tag_ranges(g))//2, len(app.out.tag_ranges(g))//2) for g in pa.GROUP_COLOR if app.out.tag_ranges(g) or app.inp.tag_ranges(g)})
print("OUT head:", app.out.get("1.0","1.0 lineend"))
# file mode
filedialog.asksaveasfilename=lambda *a,**k:"/tmp/big_id.anon.txt"
app.clear(); app.anonymize_file("/tmp/big_id.txt")
t0=time.time(); seen=[]
while time.time()-t0<150:
    app.update()
    if app._tc_on: seen.append(app.tc_pct.cget("text"))
    if not app.busy and app.out.index("end-1c")!="1.0": break
    time.sleep(0.05)
print("file mode pct:", seen[1:2], seen[-1:], "| tags:", {g:(len(app.inp.tag_ranges(g))//2, len(app.out.tag_ranges(g))//2) for g in pa.GROUP_COLOR if app.out.tag_ranges(g)})
print("inp_preview:", app.inp_preview)
app.update(); app.after(300,app.quit); app.mainloop()
os.system("import -window root /tmp/card_done.png")
app.destroy(); print("DONE")
