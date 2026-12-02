import sys,os,time,shutil; sys.path.insert(0,"/home/claude")
import faulthandler; faulthandler.dump_traceback_later(40, exit=True)
import prompt_anonymizer as pa
shutil.rmtree("/tmp/bt/out",ignore_errors=True)
app=pa.App(); app.update()
w=pa.BatchWindow(app); w.update()
w.src_var.set("/tmp/bt/src"); w.dst_var.set("/tmp/bt/out"); w._scan(); w.update()
w.start()
t=time.time()
while w.running and time.time()-t<60: w.update(); time.sleep(0.05)
print(w.info.get()); 
assert str(w.chk_btn.cget("state"))!="disabled"
ids=list(w.tree.get_children())
w.verify_all()
t=time.time()
while w.running and time.time()-t<60: w.update(); time.sleep(0.05)
print(w.info.get()); 
for i in ids: print(w.tree.item(i,"text"), "|", w.tree.set(i,"stato"))
# which findings in a.txt?
a=[i for i in ids if w.tree.item(i,"text")=="a.txt"][0]
f=w.verify_res[a][0]; print([ (x.kind,x.value) for x in f][:6])
pass
# add id: pattern via the dialog hook, then rerun
w.add_to_list("custom",["id:STCPSS##"],raw=True); print('custom now:',w._pdata()['custom_terms'].split())
w._rerun_item(a)
t=time.time()
while w.running and time.time()-t<60: w.update(); time.sleep(0.05)
for _ in range(40): w.update(); time.sleep(0.05)
while w.running: w.update(); time.sleep(0.05)
print(w.info.get(), "|", w.tree.set(a,"stato"))
print(open("/tmp/bt/out/a.txt").read())
assert "STCPSS0" not in open("/tmp/bt/out/a.txt").read()
app.destroy(); print("BATCH VERIFY OK")
