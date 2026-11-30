"""Independent hashlib oracle over actual compiled CSR instructions in Spike."""
import hashlib
import os
from pathlib import Path
import subprocess
import pytest

HERE = Path(__file__).resolve().parent

@pytest.mark.parametrize("script", ["", "EEWEEEEE", "EEBEEEEE", "EEDEEEEE", "BEEEEEEE", "WEEEEEEE"])
@pytest.mark.parametrize("logging", [False, True])
def test_seed_binding(script, logging):
    env = {**os.environ, "ZKRE_TEST_SCRIPT": script}
    cmd = [os.environ.get("SPIKE", "spike"),
           f"--extlib={HERE}/build/libzkre.so", "--isa=rv64gc_zkr_xzkre", "-m64"]
    if logging:
        cmd += ["--log-commits", "-l"]
    run = subprocess.run(cmd + [str(HERE / "build/demo")], env=env,
                         capture_output=True, text=True, timeout=30)
    assert run.returncode == 0, run.stderr[-4000:]
    words = [int(line,16) for line in run.stdout.splitlines() if len(line)==16]
    assert len(words)==23, run.stdout + run.stderr[-4000:]
    def status(j):
        if "D" in script[:j]:
            return 3  # DEAD remains latched until reset.
        return {"E":2,"W":1,"B":0}[script[j-1] if j<=len(script) else "E"]
    sample = lambda j: (0x1234+j*0x101)&65535
    for j, value in enumerate(words[:7],1):
        assert value == (status(j)<<30) | (sample(j) if status(j)==2 else 0)
    enc = lambda v: v.to_bytes(8,"big")
    digest = hashlib.sha256(b"ZKRE-SEED-INIT-v1\0" + b"".join(
        enc(v) for v in (1,0,1,1,0xabcdef))).digest()
    count=alarms=0
    for j in range(2,9):
        st=status(j)
        alarms |= 1 if st==0 else 2 if st==3 else 0
        if st==2:
            count+=1
            digest=hashlib.sha256(b"ZKRE-SEED-SAMPLE-v1\0"+digest+enc(count)+sample(j).to_bytes(2,"big")).digest()
    source_alarms=0
    for j in range(1,9):
        source_alarms |= 1 if status(j)==0 else 2 if status(j)==3 else 0
    expected=[0x5a4b524500000001,16,1,0,1,1,count,
              sum(status(j)==2 for j in range(1,9)),alarms,source_alarms,
              *[int.from_bytes(digest[i:i+8],"big") for i in range(0,32,8)],int(not alarms),0]
    assert words[7:]==expected

@pytest.mark.parametrize('script',['','WEWEWEWEWEWEWEWE','EEBEEEEEEE'])
def test_full_context_binding(script):
    env={**os.environ,'ZKRE_TEST_SCRIPT':script}
    run=subprocess.run([os.environ.get('SPIKE','spike'),f'--extlib={HERE}/build/libzkre.so',
        '--isa=rv64gc_zkr_xzkre','-m64',str(HERE/'build/context_demo')],env=env,capture_output=True,text=True,timeout=30)
    assert run.returncode==0,run.stderr[-2000:]
    values=[int(line,16) for line in run.stdout.splitlines() if len(line)==16]
    assert len(values)==24
    context=b'\x00\x40'+b'Z'*64+b'\x00\x08'+(2).to_bytes(8,'big')
    enc=lambda n:n.to_bytes(8,'big')
    digest=hashlib.sha256(b'ZKRE-CONTEXT-INIT-v2\0'+b''.join(enc(v) for v in (1,0,1,1,76))+context).digest()
    for i,v in enumerate(values[:8],1):
        digest=hashlib.sha256(b'ZKRE-SEED-SAMPLE-v1\0'+digest+enc(i)+v.to_bytes(2,'big')).digest()
    w=values[8:];alarm=int('B' in script)
    assert w==[0x5a4b524500000002,16,1,0,1,1,8,8,alarm,alarm,
        *[int.from_bytes(digest[i:i+8],'big') for i in range(0,32,8)],int(not alarm),0]
