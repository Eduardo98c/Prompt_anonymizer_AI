import sys; sys.path.insert(0,'/tmp'); sys.path.insert(0,'/home/claude')
import prompt_anonymizer as pa, fake_llm
srv=fake_llm.start(); port=srv.server_address[1]
txt="Ticket aperto da Luigi Bianchi per il Progetto Aurora presso Contoso S.p.A. server 10.1.1.1\n"*3+"altro testo\n"
e=pa.Anonymizer(); opts=dict(pa.DEFAULT_OPTS)
for prov,url in (("ollama",f"http://127.0.0.1:{port}"),("openai",f"http://localhost:{port}")):
    cfg={"provider":prov,"url":url,"model":("llama3.2:3b" if prov=="ollama" else "local-model")}
    models=pa.llm_models(pa.sanitize_llm(cfg)); print(prov,"modelli:",models)
    f,n=pa.llm_scan(txt,cfg,"find",e,opts); print(" find:",[(x.value,x.cat,x.count,x.line) for x in f], n)
    assert {x.value for x in f}=={"Luigi Bianchi","Progetto Aurora","Contoso S.p.A."},f   # niente inventati, niente IP gia' coperti
    # review: dopo l'anonimizzazione i falsi non vengono segnalati
    r=e.run(txt,opts); f2,_=pa.llm_scan(r.text,cfg,"review",e,opts); print(" review:",[x.value for x in f2])
    assert not any(e._is_known_fake(x.value) for x in f2)
# sicurezza URL
for bad in ("http://8.8.8.8:11434","https://api.example.com","http://10.0.0.5:1234"):
    try: pa.llm_check_url(bad); print("AMMESSO?!",bad); sys.exit(1)
    except pa.LocalAIError as ex: print("rifiutato",bad,"->",ex)
pa.llm_check_url("http://10.0.0.5:1234",True); pa.llm_check_url("http://[::1]:1234")
# testo lungo: campionamento
big="riga di prova Luigi Bianchi\n"*4000
c=pa.sanitize_llm({"provider":"ollama","url":f"http://127.0.0.1:{port}","model":"llama3.2:3b","max_chunks":5})
f,n=pa.llm_scan(big,c,"find",e,opts); print("lungo:",n, [x.value for x in f])
# modello vuoto
try: pa.llm_scan("x",{"url":f"http://127.0.0.1:{port}"},"find")
except pa.LocalAIError as ex: print("ok:",ex)
print("OK")
