#!/usr/bin/env python3
"""supervisor.py -- container PID 1 workload (via entrypoint.sh).

Boot sequence, tuned for Render free-tier wake (~1 min):
  1. bootstrap config if none (listeners up, REJECT until pool lands)
     -- or reuse the last config still on the ephemeral disk;
  2. start Mihomo + front.py immediately so $PORT opens fast;
  3. harvest in a background thread right away, then every
     HARVEST_INTERVAL_SEC (default 1800 = 30 min);
  4. harvest hot-reloads Mihomo via its controller; exit code 2 from
     harvest means "config swapped but reload failed" -> restart
     Mihomo here. Mihomo crash -> restart with current config.
"""
import os
import signal
import subprocess
import sys
import threading
import time

APP = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR", "/data")
MIHOMO = os.environ.get("MIHOMO_BIN", "/usr/local/bin/mihomo")
INTERVAL = int(os.environ.get("HARVEST_INTERVAL_SEC", "1800"))
CONFIG = os.path.join(DATA_DIR, "config.yaml")

procs = {}
stop = threading.Event()


def log(msg):
    print("[supervisor] %s" % msg, flush=True)


def start_mihomo():
    procs["mihomo"] = subprocess.Popen(
        [MIHOMO, "-d", DATA_DIR, "-f", CONFIG])
    log("mihomo started pid=%d" % procs["mihomo"].pid)


def restart_mihomo():
    p = procs.get("mihomo")
    if p and p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
    start_mihomo()


def harvest_loop():
    first = True
    while not stop.is_set():
        if not first:
            stop.wait(INTERVAL)
            if stop.is_set():
                return
        first = False
        try:
            rc = subprocess.run(
                [sys.executable, os.path.join(APP, "harvest_render.py")],
                timeout=900).returncode
        except Exception as e:
            log("harvest crashed: %s" % e)
            rc = 1
        log("harvest rc=%d" % rc)
        if rc == 2:
            log("reload failed in harvest; restarting mihomo")
            restart_mihomo()


def main():
    os.makedirs(DATA_DIR, exist_ok=True)
    subprocess.run([sys.executable,
                    os.path.join(APP, "harvest_render.py"),
                    "--bootstrap"], check=False)
    start_mihomo()
    procs["front"] = subprocess.Popen(
        [sys.executable, os.path.join(APP, "front.py")])
    log("front started pid=%d" % procs["front"].pid)
    threading.Thread(target=harvest_loop, daemon=True).start()

    def on_signal(signum, _frame):
        log("signal %d; shutting down" % signum)
        stop.set()
        for p in procs.values():
            if p.poll() is None:
                p.terminate()
        sys.exit(0)

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    while True:
        time.sleep(5)
        for name in ("mihomo", "front"):
            p = procs.get(name)
            if p and p.poll() is not None:
                log("%s exited rc=%s; restarting" % (name, p.returncode))
                if name == "mihomo":
                    start_mihomo()
                else:
                    procs["front"] = subprocess.Popen(
                        [sys.executable, os.path.join(APP, "front.py")])


if __name__ == "__main__":
    main()
