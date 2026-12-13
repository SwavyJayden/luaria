#!/bin/bash
# Probe do ring via /proc/PID/mem enquanto o motor está travado em waitpid.
set -x
EXTRA_ENV="LUARIA_RICH=1 LUARIA_SEM_REMAP=1 LUARIA_SEM_PRELUDE=1 LUARIA_WRAP=0 LUARIA_DIAG_G=1 LUARIA_PMX=1 LUARIA_FFLAGS=LuauCompileFastpcall=true,LuauEmitCallFeedback=false,LuauBytecodeCostModel=false,LuauCompileEmitVectorDouble=false" MOTOR_TIMEOUT=90 BOOT_WAIT=0 bash /tmp/burst2.sh 7922773201 /tmp/rich_z.luau > /tmp/probe_burst.log 2>&1 &
BURST=$!
sleep 45
PID=$(pgrep -x Main | head -1)
echo "Main pid=$PID"
cat /tmp/trace_meta.txt
RING=$(awk '{print $1}' /tmp/trace_meta.txt)
CB=$(awk '{print $2}' /tmp/trace_meta.txt)
echo "ring=$RING cb=$CB"
python3 - "$PID" "$RING" "$CB" <<'EOF'
import sys, struct
pid, ring, cb = int(sys.argv[1]), int(sys.argv[2], 0), int(sys.argv[3], 0)
f = open(f"/proc/{pid}/mem", "rb", buffering=0)
def rd(addr, n):
    f.seek(addr)
    return f.read(n)
def u64(a):
    return struct.unpack("<Q", rd(a, 8))[0]
cnt = u64(ring + 0x3048)
print("cnt =", cnt)
for off, name in [(0x3068,"precoce"),(0x3070,"mid_pc"),(0x3078,"cbody"),(0x3080,"cret"),(0x3088,"nc_pc"),(0x3090,"nc_r12"),(0x3098,"nc_ci"),(0x30a0,"nc_obj"),(0x30a8,"nc_ent"),(0x30b0,"nc_r13"),(0x3038,"last_pc"),(0x3040,"last_b0"),(0x3000,"epi"),(0x3008,"re"),(0x3010,"stdcall_fn"),(0x3018,"tne"),(0x3020,"newclosure"),(0x3028,"nc_byte3"),(0x3050,"chamadas"),(0x3060,"fimpro")]:
    v = u64(ring + off)
    rel = f" (cb{v-cb:+#x})" if cb <= v < cb+0x800 else ""
    print(f"{name:12s} = {v:#x}{rel}")
print("hist:")
n = min(cnt, 40)
for i in range(1, n+1):
    pc = u64(ring + 0x4000 + i*8)
    print(f"  {i}: {pc-cb:+#x}" if cb <= pc < cb+0x800 else f"  {i}: {pc:#x}")
EOF
kill $BURST 2>/dev/null
wait $BURST 2>/dev/null
echo done
