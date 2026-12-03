#!/usr/bin/env python3
"""Generic runner for monitor.js — the Frida flow+memory monitor.

Spawn a native harness under Frida (it loads the target lib) OR attach to a live process, then
stream the flow+memory trace. Optionally override the JS CONFIG with a JSON file.

Examples:
  # spawn a dlopen harness on one input
  python monitor_run.py --spawn /data/local/tmp/qmage/qmg_decode /data/local/tmp/qmage/sample.qmg
  # attach to a running process by name (e.g. system_server) and watch it decode
  python monitor_run.py --attach system_server
  # point at a different library
  python monitor_run.py --config libfoo.json --spawn /data/local/tmp/foo_decode in.bin
"""
import frida, sys, time, argparse, json, os

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--spawn', nargs='+', help='argv to spawn (binary + args)')
    ap.add_argument('--attach', help='pid or process name to attach to')
    ap.add_argument('--config', help='JSON file overriding the JS CONFIG block')
    ap.add_argument('--seconds', type=float, default=5.0, help='trace window for spawn mode')
    a = ap.parse_args()

    here = os.path.dirname(os.path.abspath(__file__))
    js = open(os.path.join(here, 'monitor.js'), encoding='utf-8').read()
    if a.config:
        js = js.replace('/*CONFIG*/', json.dumps(json.load(open(a.config))) + ' || ')
    dev = frida.get_usb_device(timeout=8)

    def onmsg(m, d):
        if m['type'] == 'log': print('   ' + m['payload'])
        elif m['type'] == 'error': print('   [ERR] ' + m.get('description', ''))

    if a.spawn:
        out = []
        pid = dev.spawn(a.spawn)
        dev.on('output', lambda p, fd, data:
               out.append(data.decode('latin1', 'replace')) if p == pid and fd == 1 else None)
        sess = dev.attach(pid)
        sc = sess.create_script(js); sc.on('message', onmsg); sc.load()
        dev.resume(pid)
        t = time.time()
        while time.time() - t < a.seconds:
            time.sleep(0.3)
        try: sess.detach()
        except Exception: pass
        try: dev.kill(pid)
        except Exception: pass
        if out:
            print('   --- harness stdout ---\n   ' + ''.join(out).replace('\n', '\n   '))
    elif a.attach:
        target = int(a.attach) if a.attach.isdigit() else a.attach
        sess = dev.attach(target)
        sc = sess.create_script(js); sc.on('message', onmsg); sc.load()
        # Time-boxed so this runs non-interactively (the agent attaches, the user
        # triggers the action during the window, then we detach + return the trace).
        # Interactive callers can still pass a long --seconds.
        win = a.seconds if a.seconds and a.seconds > 5 else 15.0
        print('[*] attached to %s -- tracing for %.0fs (trigger the action NOW)' % (a.attach, win))
        t = time.time()
        while time.time() - t < win:
            time.sleep(0.3)
        try: sess.detach()
        except Exception: pass
    else:
        ap.error('need --spawn or --attach')

if __name__ == '__main__':
    main()
