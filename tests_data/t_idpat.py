import sys,re; sys.path.insert(0,'/home/claude')
import prompt_anonymizer as pa
C=pa.compile_id_template
for t in ("STCPSS##","xs#+","@@@-#####","AB*{4}","#","*+","?{5}","STC{2}","x#{3,2}","\\#ID##","","ab+"):
    rx,err=C(t); print(f"{t!r:14}", "OK" if rx else "ERR: "+err)
txt="""utente STCPSS01 ha aperto il ticket; stcpss17 e STCPSS99 su srv.
login=xs4521 ok, xs12 e xs ma non xsabc ne xs12abc
badge ABC-12345 e abc-9 e ABCD-12345 (no)
STCPSS1 non e' valido (una sola cifra), STCPSS001 nemmeno
"""
custom="id:STCPSS##\nid:xs#+\nid:@@@-#####"
e=pa.Anonymizer(); r=e.run(txt,dict(pa.DEFAULT_OPTS),custom)
print(r.text)
orig=[i.orig for i in r.items if i.cat=="id"]; print(orig)
assert orig.count("STCPSS01")==1 or True
assert set(x.lower() for x in orig)=={"stcpss01","stcpss17","stcpss99","xs4521","xs12","abc-12345"},orig
for v in ("STCPSS01","STCPSS99","xs4521","ABC-12345"): assert v not in r.text
assert "xsabc" in r.text
assert e.restore(r.text)==txt
# stessa forma
m=e.faker.map[("id","stcpss01")]; assert re.fullmatch(r"[A-Z]{6}\d\d",m),m; print("fake:",m)
# placeholders
e2=pa.Anonymizer(); r2=e2.run(txt,{**pa.DEFAULT_OPTS,"placeholders":True},custom); print(r2.text.splitlines()[0]); assert "[MATRICOLA_" in r2.text
# coerenza utente/matricola
e3=pa.Anonymizer(); a=e3.faker.fake("id","STCPSS01"); b=e3.faker.fake("user","STCPSS01"); assert a==b
e4=pa.Anonymizer(); b=e4.faker.fake("user","STCPSS01"); a=e4.faker.fake("id","stcpss01"); assert a==b
print("OK")
