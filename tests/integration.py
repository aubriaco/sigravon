import subprocess,time,signal,tempfile,sys
from pathlib import Path
with tempfile.TemporaryDirectory() as d:
 logs=[];ps=[]
 try:
  for name,port,args in [('a',18761,[]),('b',18762,['-c127.0.0.1:18761'])]:
   log=open(Path(d)/(name+'.log'),'w+');logs.append(log)
   ps.append(subprocess.Popen([str(Path(sys.argv[1]).resolve()),f'-h127.0.0.1:{port}',f'-s{d}/{name}']+args,stdout=log,stderr=log))
   time.sleep(2)
  for p in ps:assert p.poll() is None,'node exited early'
  for p in reversed(ps):
   p.send_signal(signal.SIGINT);assert p.wait(timeout=15)==0
  for log in logs:
   log.seek(0);s=log.read();print(s[-1800:]);assert 'Chain intialized!' in s;assert 'Sync error' not in s
  a={x.name for x in (Path(d)/'a').iterdir() if x.name!='metadata'}
  b={x.name for x in (Path(d)/'b').iterdir() if x.name!='metadata'}
  assert a == b and len(a)==3, (a,b)
  print('Two-node sync, finalized hashes, distribution and shutdown passed.')
 finally:
  for p in ps:
   if p.poll() is None:p.kill();p.wait()
